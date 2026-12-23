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
//
// Each mount is on a directory of its parent mount, and a location names the
// mount it is in, as Linux's path walk carries (vfsmount, dentry): a walk
// enters at a name the topmost mount on that directory of the mount it is in,
// and ".." at a mount's root climbs to where that mount is mounted. Two mounts
// may share a path (a root moved onto /, a mount covered by another) and stay
// apart.
type Namespace struct {
	root   FileSystem
	rootM  *Mount              // the view's root mount
	topM   *Mount              // the mount whose root a path from the namespace root starts at
	mounts map[string][]*Mount // every mount but the root, by its mount point's clean absolute path
	byID   map[int]*Mount
	view   *view
	policy Policy

	// Path resolution is a hot path (every stat/open walks every component
	// through both overlay layers). When the root reports a mutation generation
	// (generational), cache the walked location per path and reuse it while the
	// generation is unchanged. A change to the root's name space bumps the
	// generation and so invalidates every entry; a mount change clears the
	// cache since mounts are not part of the overlay's generation. A root that
	// versions each directory (DirGenerational) narrows this: genOf is then its
	// epoch, and an entry also holds the version of every directory its walk
	// looked in. A walk may cross into a mounted filesystem that owns its names
	// (OwnedNames) and stay cacheable, holding that filesystem's versions too.
	genOf   func() uint64 // nil if the root does not report a generation
	touch   func()        // bumps the root's generation, for Invalidate
	rootSrc *genSrc
	cacheMu sync.Mutex
	cache   resolveCache

	// heldFS is the mounts on directories of each filesystem that changes
	// beside the namespace (a host bind). A walk finds such a mount on its
	// directory wherever that is now, and calls moved when it is no longer at
	// its mount point.
	heldFS map[FileSystem][]*Mount
	moved  func()
}

// view tells the mounts of one Namespace from those of another.
type view struct{ _ byte }

// A Mount is a filesystem attached in a Namespace: on the directory Path names
// in its parent mount, or the root of the view.
type Mount struct {
	FS     FileSystem
	ID     int    // the embedder's name for it, by which a location held from another view finds it; 0 for none
	Parent *Mount // nil for the root
	Path   string // the clean absolute path of its mount point, "/" for the root
	view   *view
	src    *genSrc
	pt     Loc // with held, the directory it is on, in a filesystem that changes beside the namespace
	held   bool
}

func (m *Mount) mp() string { return strings.TrimSuffix(m.Path, "/") }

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
	ns := &Namespace{root: root, mounts: map[string][]*Mount{}, byID: map[int]*Mount{}, view: &view{}}
	if g, ok := root.(Generational); ok {
		ns.genOf = g.Gen
		ns.touch = g.Touch
		ns.rootSrc = &genSrc{}
	}
	if g, ok := root.(DirGenerational); ok {
		ns.genOf = g.Epoch
		ns.rootSrc.dirGen = g.DirGen
	}
	ns.rootM = &Mount{FS: root, Path: "/", view: ns.view, src: ns.rootSrc}
	ns.topM = ns.rootM
	return ns
}

// RootMount is the view's root mount.
func (ns *Namespace) RootMount() *Mount { return ns.rootM }

// ByID is the mount the embedder named id, or nil.
func (ns *Namespace) ByID(id int) *Mount { return ns.byID[id] }

// SetRootID names the root mount id, for locations held from other views.
func (ns *Namespace) SetRootID(id int) {
	delete(ns.byID, ns.rootM.ID)
	ns.rootM.ID = id
	if id != 0 {
		ns.byID[id] = ns.rootM
	}
}

// SetTop makes m, a mount of this view on "/", where a path from the
// namespace root starts: a process root that is that mount's root resolves
// as Resolve does, and the mounts below it on "/" are out of its reach.
func (ns *Namespace) SetTop(m *Mount) {
	ns.topM = m
	ns.dropCache()
}

// Attach mounts fsys as the mount named id on the point pt of parent, a mount
// of this view (the root for nil): on the directory at pt.Path, and, when pt
// has a node in a filesystem that changes beside the namespace, on that
// directory wherever a walk meets it (see MountOn).
func (ns *Namespace) Attach(parent *Mount, pt Loc, fsys FileSystem, id int) *Mount {
	if parent == nil {
		parent = ns.rootM
	}
	at := "/" + clean(pt.Path)
	m := &Mount{FS: fsys, ID: id, Parent: parent, Path: at, view: ns.view}
	if o, ok := fsys.(OwnedNames); ok {
		m.src = &genSrc{mp: m.mp(), whole: o.Gen}
		if d, ok := fsys.(DirGenerational); ok {
			m.src.whole, m.src.dirGen = d.Epoch, d.DirGen
		}
	}
	if pt.Node != nil && !ns.owned(pt.FS) {
		pt.Path, pt.Mnt = at, parent
		m.pt, m.held = pt, true
		if ns.heldFS == nil {
			ns.heldFS = map[FileSystem][]*Mount{}
		}
		ns.heldFS[pt.FS] = append(ns.heldFS[pt.FS], m)
	}
	ns.mounts[at] = append(ns.mounts[at], m)
	if id != 0 {
		ns.byID[id] = m
	}
	ns.dropCache()
	return m
}

func (ns *Namespace) dropCache() {
	ns.cacheMu.Lock()
	ns.cache = resolveCache{}
	ns.cacheMu.Unlock()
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
	if _, err := ns.Resolve("/"+clean(at), true); err != nil {
		return err
	}
	ns.MountShadow(at, mfs)
	return nil
}

// MountOn attaches mfs on the directory pt, a location this namespace
// resolved, over what is mounted there. The mount stays on that directory:
// when pt's filesystem can change beside the namespace, a walk that meets the
// directory under another name enters the mount there, a walk of the old
// point no longer does, and either calls the function OnMountMoved set.
func (ns *Namespace) MountOn(pt Loc, mfs FileSystem) {
	at := "/" + clean(pt.Path)
	ns.Attach(ns.stackTop(ns.mountFor(pt), at), pt, mfs, 0)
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

// heldOn is the mount of parent made with MountOn on the directory child of
// fsys, when it has one.
func (ns *Namespace) heldOn(parent *Mount, fsys FileSystem, child Node) *Mount {
	for _, m := range ns.heldFS[fsys] {
		if m.Parent == parent && sameLoc(Loc{FS: fsys, Node: child}, m.pt) {
			return m
		}
	}
	return nil
}

// MountShadow attaches fs at the absolute directory at, over what is mounted
// there, without requiring at to already resolve: the mount shadows whatever
// is (or is not) at that path, so a bind the embedder declares works even
// where the backing filesystem has no such directory.
func (ns *Namespace) MountShadow(at string, mfs FileSystem) {
	at = "/" + clean(at)
	ns.Attach(ns.stackTop(ns.mountAt(at), at), Loc{Path: at}, mfs, 0)
}

// Unmount removes the topmost mount at the given point and reports whether one
// was there; the mounts on it go onto its parent. A path that is not a mount
// point is left untouched.
func (ns *Namespace) Unmount(at string) bool {
	at = "/" + clean(at)
	m := ns.mountAt(at)
	if m == ns.topM || m.Path != at {
		return false
	}
	ns.mounts[at] = slices.DeleteFunc(ns.mounts[at], func(c *Mount) bool { return c == m })
	if len(ns.mounts[at]) == 0 {
		delete(ns.mounts, at)
	}
	if m.ID != 0 && ns.byID[m.ID] == m {
		delete(ns.byID, m.ID)
	}
	if m.held {
		ns.heldFS[m.pt.FS] = slices.DeleteFunc(ns.heldFS[m.pt.FS], func(c *Mount) bool { return c == m })
		if len(ns.heldFS[m.pt.FS]) == 0 {
			delete(ns.heldFS, m.pt.FS)
		}
	}
	for _, list := range ns.mounts {
		for _, c := range list {
			if c.Parent == m {
				c.Parent = m.Parent
			}
		}
	}
	ns.dropCache()
	return true
}

// over is the mount on the place at of m, the last made when several are.
func over(list []*Mount, m *Mount) *Mount {
	var top *Mount
	for _, c := range list {
		if c.Parent == m {
			top = c
		}
	}
	return top
}

// stackTop is the topmost mount stacked on the place at of m, m itself when
// none is.
func (ns *Namespace) stackTop(m *Mount, at string) *Mount {
	list := ns.mounts[at]
	for len(list) > 0 {
		c := over(list, m)
		if c == nil {
			break
		}
		m = c
	}
	return m
}

// mountAt is the mount a walk from the namespace root is in at the clean
// absolute path p, reached a name at a time without symlinks: at each name
// it enters the mounts there, and at the root none.
func (ns *Namespace) mountAt(p string) *Mount {
	m := ns.topM
	if len(ns.mounts) == 0 {
		return m
	}
	for i := 2; i <= len(p); i++ {
		if i == len(p) || p[i] == '/' {
			m = ns.stackTop(m, p[:i])
		}
	}
	return m
}

// mountFor is the mount of this view the location l is in: its own, the one
// with its mount's id for a location held from another view, else the mount
// with l's filesystem nearest above its path, else the one a walk is in there.
// A non-directory whose mount this view does not have (one detached, another
// namespace's, an embedder's internal mount) stays in that mount, as no walk
// goes on from it.
func (ns *Namespace) mountFor(l Loc) *Mount {
	if m := l.Mnt; m != nil {
		if m.view == ns.view {
			return m
		}
		if c := ns.byID[m.ID]; m.ID != 0 && c != nil {
			return c
		}
		if m.ID != 0 && l.Node != nil && l.Node.Kind() != Dir {
			return m
		}
	}
	p := "/" + clean(l.Path)
	m := ns.mountAt(p)
	if l.FS == nil || m.FS == l.FS {
		return m
	}
	var best *Mount
	if ns.rootM.FS == l.FS {
		best = ns.rootM
	}
	for _, list := range ns.mounts {
		for _, c := range list {
			if _, ok := under(p, c.Path); ok && c.FS == l.FS && (best == nil || len(c.Path) > len(best.Path)) {
				best = c
			}
		}
	}
	if best != nil {
		return best
	}
	return m
}

// under is the path of p below the mount point at, "" for at itself, false
// when p is not at or below it. Both are clean absolute.
func under(p, at string) (string, bool) {
	switch {
	case p == at:
		return "", true
	case at == "/":
		return p, true
	case len(p) > len(at) && p[len(at)] == '/' && p[:len(at)] == at:
		return p[len(at):], true
	}
	return "", false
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
	// Mnt is the mount it is in; without one, the mount a walk from the
	// namespace root is in at Path.
	Mnt *Mount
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

// isCleanAbs is whether p is a clean absolute path: it begins with "/" and has
// no empty, "." or ".." component and no trailing slash. Only such a path has a
// prefix that is itself a path, so only such a path is resumed from a cached
// ancestor; a raw path with dots is left to the full walk, whose ".." follows
// the symlink target as POSIX requires.
func isCleanAbs(p string) bool {
	if len(p) == 0 || p[0] != '/' {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] != '/' {
			continue
		}
		switch {
		case i+1 == len(p): // trailing "/"
			return false
		case p[i+1] == '/': // "//"
			return false
		case p[i+1] == '.':
			if i+2 == len(p) || p[i+2] == '/' { // "/." component
				return false
			}
			if p[i+2] == '.' && (i+3 == len(p) || p[i+3] == '/') { // ".." component
				return false
			}
		}
	}
	return true
}

// longestCachedPrefix is the deepest proper ancestor directory of p that is a
// fresh cached resolution at generation g: the directory to resume the walk of
// p from, the rest of p relative to it, and the versions that directory's
// resolution depended on. Seeding those versions into the walk keeps the
// whole-path result it produces dependent on the same ancestors, so a later
// change to one of them invalidates it exactly as a full walk's result. It
// validates each candidate with the same generation and stamp checks the
// whole-path cache uses, caches nothing, and follows no symlink. Most of p's
// components are the shared prefix of many of a workload's paths; resuming from
// it skips re-looking them up a backend directory at a time.
func (ns *Namespace) longestCachedPrefix(p string, g uint64) (Loc, string, []dirStamp, bool) {
	if !isCleanAbs(p) {
		return Loc{}, "", nil, false
	}
	for i := strings.LastIndexByte(p, '/'); i > 0; i = strings.LastIndexByte(p[:i], '/') {
		prefix := p[:i]
		ns.cacheMu.Lock()
		e := ns.cache.get(resolveKey{p: prefix}, g)
		var loc Loc
		var stamps []dirStamp
		ok := e != nil && e.err == nil && e.loc.Node != nil && e.loc.Node.Kind() == Dir
		if ok {
			loc = e.loc
			loc.Node = cloneNode(e.loc.Node)
			ok = loc.Node != nil
			stamps = append([]dirStamp(nil), e.stamps...)
		}
		ns.cacheMu.Unlock()
		if ok {
			return loc, p[i+1:], stamps, true
		}
	}
	return Loc{}, "", nil, false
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
	// Resume the walk from the deepest cached ancestor of p, if any, instead of
	// the namespace root: its resolution and the versions it depended on are
	// seeded so the result stays correct and is invalidated the same way.
	start, suffix := ns.top(), p
	if pl, rest, pstamps, ok := ns.longestCachedPrefix(p, g); ok {
		start, suffix = pl, rest
		st.stamps = append(st.stamps, pstamps...)
	}
	loc, err := ns.walkIn(start, suffix, followLast, 0, &st, "", nil)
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

// enter moves the walk into the mount m.
func (ns *Namespace) enter(st *walkState, m *Mount) {
	if st == nil {
		return
	}
	st.src = m.src
	switch {
	case m.src == nil:
		if m != ns.rootM {
			st.crossed = true
		}
	case st.track && m.src != ns.rootSrc:
		st.stamps = append(st.stamps, dirStamp{src: m.src, gen: m.src.whole(), whole: true})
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
	return Loc{FS: e.loc.FS, Path: e.path, Dir: cloneNode(e.loc.Dir), Mnt: e.loc.Mnt}, nil, true
}

// Locate is where the held location l is now: l while its path still reaches
// its node in its mount, else where its filesystem (a Locator) finds the node
// now, in that mount or another of the same filesystem. false when no path
// reaches the node.
func (ns *Namespace) Locate(l Loc) (Loc, bool) {
	if l.Node == nil {
		return l, true
	}
	l = ns.rebase(l)
	m := l.Mnt
	if r, err := ns.Resolve(l.Path, false); err == nil && r.Mnt == m && SameObject(r, l) {
		r.Path = absPath(r.Path)
		return r, true
	}
	if r, ok := ns.LocateIn(m, l); ok {
		return r, true
	}
	if _, ok := l.FS.(Locator); !ok {
		return Loc{}, false
	}
	others := []*Mount{ns.rootM}
	for _, list := range ns.mounts {
		others = append(others, list...)
	}
	for _, c := range others {
		if c != m && c.FS == l.FS {
			if r, ok := ns.LocateIn(c, l); ok {
				return r, true
			}
		}
	}
	return Loc{}, false
}

// LocateIn is where the held location l, an object of m's filesystem, is now
// in the mount m: at its path while that still reaches it there, else where
// its filesystem (a Locator) finds it.
func (ns *Namespace) LocateIn(m *Mount, l Loc) (Loc, bool) {
	if l.Node == nil || m == nil {
		return Loc{}, false
	}
	if r, ok := ns.within(m, "/"+clean(l.Path)); ok && SameObject(r, l) {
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
	if r, ok := ns.within(m, "/"+clean(m.mp()+"/"+rel)); ok && SameObject(r, l) {
		return r, true
	}
	return Loc{}, false
}

// within is the object at the clean absolute path p in m, looked up a name at
// a time from m's root without crossing a mount or following a symlink.
func (ns *Namespace) within(m *Mount, p string) (Loc, bool) {
	rel, ok := under(p, m.Path)
	if !ok {
		return Loc{}, false
	}
	cur := Loc{FS: m.FS, Node: m.FS.Root(), Path: m.mp(), Mnt: m}
	for _, name := range strings.Split(rel, "/") {
		if name == "" {
			continue
		}
		if cur.Node.Kind() != Dir {
			return Loc{}, false
		}
		child, err := cur.FS.Lookup(cur.Node, name)
		if err != nil {
			return Loc{}, false
		}
		cur = Loc{FS: m.FS, Node: child, Path: fastJoin(cur.Path, name), Mnt: m}
	}
	cur.Path = absPath(cur.Path)
	return cur, true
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
	pl := Loc{FS: cur.FS, Node: pn, Path: "/" + clean(parent(cur.Path)), Mnt: cur.Mnt}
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

// isRoot is whether l is the root of the walk o (the namespace root for a
// plain walk), which ".." does not leave.
func (ns *Namespace) isRoot(o *walkOpts, l Loc) bool {
	if o == nil || o.top && !o.scoped {
		return l.Path == "" && l.Mnt == ns.topM
	}
	return l.Mnt == o.root.Mnt && sameLoc(l, o.root)
}

// isRootAt is isRoot for the directory at the path p of m.
func (ns *Namespace) isRootAt(o *walkOpts, m *Mount, p string) bool {
	if o == nil || o.top && !o.scoped {
		return p == "" && m == ns.topM
	}
	return m == o.root.Mnt && p == o.root.Path
}

// top is the namespace root's location.
func (ns *Namespace) top() Loc {
	return Loc{FS: ns.topM.FS, Node: ns.topM.FS.Root(), Mnt: ns.topM}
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
	l = ns.rebase(l)
	l.Path = strings.TrimSuffix(l.Path, "/")
	return l
}

// rebase is the held location l in its mount of this view, at its path there:
// a location taken in another view where its mount was elsewhere keeps its
// place in the mount, as a mount moved with MS_MOVE takes the directories
// held in it along.
func (ns *Namespace) rebase(l Loc) Loc {
	l.Path = "/" + clean(l.Path)
	m := ns.mountFor(l)
	if l.Mnt != nil && l.Mnt != m && l.Mnt.Path != m.Path {
		if rel, ok := under(l.Path, l.Mnt.Path); ok {
			l.Path = "/" + clean(m.Path+rel)
		}
	}
	l.Mnt = m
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
	o := &walkOpts{root: root, top: w.Root.Node == nil || root.Path == "" && root.Mnt == ns.topM && sameLoc(root, ns.top()), noSymlinks: w.NoSymlinks, noMagic: w.NoMagic, missingOK: true}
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
		if !o.plain() || start.Path != "" || start.Mnt != root.Mnt || !sameLoc(start, root) {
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
			e.loc = Loc{FS: loc.FS, Dir: cloneNode(loc.Dir), Mnt: loc.Mnt}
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
	if over(ns.mounts[childPath], dl.Mnt) != nil {
		return ns.crossAt(nil, Loc{Path: childPath, Mnt: dl.Mnt}), nil, true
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
		return Loc{FS: dl.FS, Path: childPath, Dir: dl.Node, Mnt: dl.Mnt}, nil, true
	case err != nil:
		return Loc{}, err, true
	case w.FollowLast && child.Kind() == Symlink:
		return Loc{}, nil, false
	}
	return Loc{FS: dl.FS, Node: child, Path: childPath, Dir: dl.Node, Mnt: dl.Mnt}, nil, true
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
			case first == ".." && ns.isRoot(o, from):
				if o.beneath {
					return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrCrossDevice}
				}
				continue
			case first == "..":
				to, ok := ns.up(from)
				if !ok {
					to = ns.dotdot(nil, o, from, "", nil)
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
	if se == nil || se.gen != g || se.err != nil || se.loc.Mnt != from.Mnt || !sameLoc(se.loc, from) {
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
	return ns.walkIn(ns.top(), p, followLast, hops, st, floor, o)
}

// crossAt is l entered into what is mounted on its place in its mount,
// the topmost of the mounts stacked there, l itself when none is.
func (ns *Namespace) crossAt(st *walkState, l Loc) Loc {
	at := l.Path
	if at == "" {
		at = "/"
	}
	list := ns.mounts[at]
	for len(list) > 0 {
		m := over(list, l.Mnt)
		if m == nil {
			break
		}
		ns.enter(st, m)
		l = Loc{FS: m.FS, Node: m.FS.Root(), Path: l.Path, Mnt: m}
	}
	return l
}

// climb is where ".." from cur goes up from, as Linux's follow_dotdot: the
// place cur is in its mount, or at a mount's root the point it is mounted on,
// past mounts stacked on a mount's root, as m and the path p there. stay is
// set where ".." stays at cur: the walk's root, a root no mount is under, or
// a mount on the walk's root.
func (ns *Namespace) climb(o *walkOpts, cur Loc) (m *Mount, p string, stay bool) {
	m = cur.Mnt
	if ns.isRoot(o, cur) {
		return m, cur.Path, true
	}
	mp := m.mp()
	if _, ok := under(absPath(cur.Path), m.Path); cur.Path != mp && (ok || !sameLoc(cur, Loc{FS: m.FS, Node: m.FS.Root()})) {
		return m, cur.Path, false
	}
	for {
		if m.Parent == nil {
			return cur.Mnt, cur.Path, true
		}
		pt := m.mp()
		m = m.Parent
		if ns.isRootAt(o, m, pt) {
			return cur.Mnt, cur.Path, true
		}
		if pt != m.mp() {
			return m, pt, false
		}
	}
}

// dotdot is where ".." from cur goes: the directory above the place climb
// finds, entered into what is mounted there; at the walk's root, cur entered
// into what is mounted on it. Within a confined filesystem whose mount point
// is floor it stays at floor.
func (ns *Namespace) dotdot(st *walkState, o *walkOpts, cur Loc, floor string, trail *[]Loc) Loc {
	m, p, stay := ns.climb(o, cur)
	if stay || floor != "" && len(parent(p)) < len(floor) {
		return ns.crossAt(st, cur)
	}
	par := parent(p)
	if m != cur.Mnt {
		ns.enter(st, m)
	}
	if trail != nil {
		if l, ok := passed(*trail, par, m); ok {
			return ns.crossAt(st, l) // its walk here stamped the directories it looked in
		}
	}
	if st != nil {
		for d, top := par, m.mp(); len(d) > len(top); {
			d = parent(d)
			st.lookIn(d) // atIn walks down to par from the mount's root
		}
	}
	l := ns.crossAt(st, ns.atIn(m, par))
	if trail != nil {
		*trail = append(*trail, l)
	}
	return l
}

// walkIn walks p from cur, which a relative p starts at.
func (ns *Namespace) walkIn(cur Loc, p string, followLast bool, hops int, st *walkState, floor string, o *walkOpts) (Loc, error) {
	ns.enter(st, cur.Mnt)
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
			if o != nil && o.beneath && ns.isRoot(o, cur) {
				return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrCrossDevice}
			}
			if cur.Path != "" && cur.Path == st.anchor.Path && sameLoc(cur, st.anchor) {
				// The held directory the walk began or jumped at goes up
				// from wherever it is now.
				st.anchor = Loc{}
				if l, ok := ns.Locate(cur); ok {
					cur.Path, cur.Mnt = strings.TrimSuffix(l.Path, "/"), l.Mnt
				} else if to, ok := ns.up(cur); ok {
					cur = to
					ns.enter(st, cur.Mnt)
					if removedDir(cur.Node) {
						st.anchor = cur
					}
					trail = append(trail[:0], cur)
					tried = false
					continue
				}
				trail = append(trail[:0], cur)
			}
			cur = ns.dotdot(st, o, cur, floor, &trail)
			tried = false
			continue
		}
		childPath := fastJoin(cur.Path, name)
		// A mount point shadows whatever is at its path: enter the mounted
		// filesystem's root without requiring the point to exist underneath, so
		// a bind at a path the backing fs lacks still resolves (a mount point
		// that does exist ends up here too, with the same result).
		if list, ok := ns.mounts[childPath]; ok {
			if m := over(list, cur.Mnt); m != nil {
				if m.held && !ns.stillOn(cur, name, m.pt) {
					ns.mountMoved()
					goto look
				}
				cur = ns.crossAt(st, Loc{Path: childPath, Mnt: cur.Mnt})
				trail = append(trail, cur)
				tried = false
				continue
			}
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
				return Loc{FS: cur.FS, Path: childPath, Dir: cur.Node, Mnt: cur.Mnt}, nil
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
					ns.enter(st, cur.Mnt)
					st.anchor, st.lastLink = cur, isLast
					trail = append(trail[:0], cur)
					tried = false
					continue
				}
			}
			// A magic link names an object (an absolute target, or a token); a
			// relative target on a MagicLinker is an ordinary symlink (/proc/self).
			// One that is no path resolves to itself in every walk, whatever its
			// text reads as.
			if m, ok := child.(MagicLinker); ok {
				tgt, isPath := m.MagicLink()
				if o != nil && (!isPath || path.IsAbs(tgt)) {
					switch {
					case o.noMagic:
						return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrLoop}
					case o.scoped:
						return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrCrossDevice}
					}
				}
				if !isPath {
					if !isLast {
						return Loc{}, &fs.PathError{Op: "resolve", Path: p, Err: ErrNotDir}
					}
					st.lastLink = true
					if ol, ok := child.(ObjectLinker); ok {
						child = ol.LinkedObject()
					}
					cur = Loc{FS: cur.FS, Node: child, Path: childPath, Mnt: cur.Mnt}
					continue
				}
				if o != nil && path.IsAbs(tgt) {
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
				symFloor = cur.Mnt.mp()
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
			if m := ns.heldOn(cur.Mnt, cur.FS, child); m != nil && m.Path != childPath {
				ns.mountMoved()
				ns.enter(st, m)
				cur = ns.crossAt(st, Loc{FS: m.FS, Node: m.FS.Root(), Path: childPath, Mnt: m})
				trail = append(trail, cur)
				tried = false
				continue
			}
		}
		cur = Loc{FS: cur.FS, Node: child, Path: childPath, Mnt: cur.Mnt}
		trail = append(trail, cur)
	}
	return cur, nil
}

// passed is the location at path p of m the walk has already been at.
func passed(trail []Loc, p string, m *Mount) (Loc, bool) {
	for i := len(trail) - 1; i >= 0; i-- {
		if trail[i].Path == p && trail[i].Mnt == m {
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
		return Loc{FS: cur.FS, Node: n, Path: full, Mnt: cur.Mnt}, nil, true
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
		return Loc{FS: cur.FS, Path: full, Dir: dir, Mnt: cur.Mnt}, nil, true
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

// IsMount is whether a walk from the namespace root enters a mount at the
// absolute path p.
func (ns *Namespace) IsMount(p string) bool {
	p = "/" + clean(p)
	m := ns.mountAt(p)
	return m != ns.topM && m.Path == p
}

// MountOf returns the mount point of the mount a walk from the namespace root
// is in at the clean absolute path p ("/" for the root) and its filesystem.
func (ns *Namespace) MountOf(p string) (string, FileSystem) {
	m := ns.mountAt(p)
	return m.Path, m.FS
}

// atIn is the location of the clean absolute path p in m, found from m's root
// without symlink or mount handling (used for the parent of a resolved path).
func (ns *Namespace) atIn(m *Mount, p string) Loc {
	cur := Loc{FS: m.FS, Node: m.FS.Root(), Path: m.mp(), Mnt: m}
	rel, ok := under(absPath(p), m.Path)
	if !ok {
		return cur
	}
	for _, name := range strings.Split(rel, "/") {
		if name == "" || name == "." {
			continue
		}
		child, err := cur.FS.Lookup(cur.Node, name)
		if err != nil {
			return cur // best effort; parent of a resolved path exists
		}
		cur = Loc{FS: cur.FS, Node: child, Path: fastJoin(cur.Path, name), Mnt: m}
	}
	return cur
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
