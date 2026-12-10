package sandbox

import (
	"bytes"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/readonly"
	"github.com/samyfodil/laboon/internal/namespace"
)

// Mount propagation, as Documentation/filesystems/sharedsubtree.rst has it.
// Every mount of every mount namespace is a record in dfs.dynMounts: the ones
// each view mounts itself (the root, the pseudo filesystems, Config.Mounts)
// as base records, and the mount(2) mounts. A record names its peer group
// (group) and the group it receives from (master), as mountinfo shows them;
// a mount or umount under a shared mount reaches the corresponding place in
// every peer of it and, one way, in every slave.

const (
	msSilent  = 0x8000
	mntDetach = 2
)

// mntDesc is what mountinfo shows of a mount besides its place in the tree.
type mntDesc struct {
	fstype, source string
	opts, super    string // the mount's options and its filesystem's
	dev            uint64 // where the record has no filesystem of its own (a per-view pseudo filesystem)
}

// cleanAbs is p as a clean absolute path.
func cleanAbs(p string) string { return path.Clean("/" + p) }

// below is p's path under the directory at ("" for at itself), false when p
// is neither at nor under it. Both are clean absolute paths.
func below(p, at string) (string, bool) {
	switch {
	case p == at:
		return "", true
	case at == "/":
		return p, true
	case strings.HasPrefix(p, at+"/"):
		return p[len(at):], true
	}
	return "", false
}

// joinRel is the path rel (as below gives it) under at.
func joinRel(at, rel string) string {
	switch {
	case rel == "":
		return at
	case at == "/":
		return rel
	}
	return at + rel
}

func (fs *dfs) newMntID() int {
	if fs.nextMntID == 0 {
		fs.nextMntID = 21
	}
	fs.nextMntID++
	return fs.nextMntID - 1
}

func (fs *dfs) newGroup() int {
	fs.nextGroup++
	return fs.nextGroup
}

// rootSpot is a task's root as Linux's fs->root holds it: a mount of its
// mount namespace and a place in that mount. A walk starts there, so what is
// mounted on that place or above it afterwards (a root moved or mounted onto
// /) is out of its reach until a chroot or setns moves the root.
type rootSpot struct {
	ns  int
	mnt int    // the mount's id, 0 when none is known
	at  string // the root's path
}

// nsRoot is the root of a task of namespace ns that has not chrooted: the
// namespace's root mount, whose parent is not in ns.
func nsRoot(ms []dynMount, ns int) rootSpot {
	r := rootSpot{ns: ns, at: "/"}
	for _, m := range ms {
		if m.ns == ns && !slices.ContainsFunc(ms, func(p dynMount) bool { return p.ns == ns && p.id == m.parent }) {
			r.mnt = m.id
			break
		}
	}
	return r
}

// rootSpot is where g's root is in the mounts ms: the mount the held root
// directory is in, by its filesystem, else by its path.
func (g *dguest) rootSpot(ms []dynMount) rootSpot {
	ns := g.mntns()
	l := g.rootLoc()
	if l.Node == nil {
		return nsRoot(ms, ns)
	}
	r := rootSpot{ns: ns, at: cleanAbs(l.Path)}
	i := walkMount(ms, ns, l)
	if i < 0 {
		i = mountByFS(ms, ns, l.FS, r.at)
	}
	if i < 0 {
		i = mtop(ms, nsRoot(ms, ns), r.at)
	}
	if i >= 0 {
		r.mnt = ms[i].id
	}
	return r
}

// cut is the mounts a walk from r cannot reach: each mounted on r's place or
// on a place above it but r's mount and the mounts it is on, with the mounts
// below it. A walk starts at r and never goes up past it.
func cut(ms []dynMount, r rootSpot) map[int]bool {
	set := map[int]bool{}
	keep := map[int]bool{}
	for id := r.mnt; id != 0 && !keep[id]; {
		j := indexOfID(ms, id)
		if j < 0 || ms[j].ns != r.ns {
			break
		}
		keep[id] = true
		id = ms[j].parent
	}
	if len(keep) == 0 {
		return set
	}
	for j, m := range ms {
		if m.ns != r.ns || keep[m.id] || set[j] {
			continue
		}
		if _, ok := below(r.at, m.at); ok {
			subtree(ms, j, set)
		}
	}
	return set
}

// mtop is the index of the mount that p is in for a walk from r: the topmost
// of the deepest mount points at or above p it reaches (reached); -1 if none.
func mtop(ms []dynMount, r rootSpot, p string) int {
	vis := reached(ms, r)
	best, bl := -1, -1
	for i, m := range ms {
		if m.ns != r.ns || !vis[i] {
			continue
		}
		if _, ok := below(p, m.at); ok && len(m.at) >= bl {
			best, bl = i, len(m.at)
		}
	}
	return best
}

// target is the index of the mount a mount made at p for a walk from r goes
// on, as Linux's lock_mount finds it: the mount p is in, or where p is that
// mount's root, the topmost of the mounts stacked there, those a walk from r
// does not enter (on its root) included. -1 if none.
func target(ms []dynMount, r rootSpot, p string) int {
	d := mtop(ms, r, p)
	if d >= 0 && ms[d].at == p {
		d = stackTop(ms, d)
	}
	return d
}

// targetOf is target for the place loc a walk found: the mount it found loc
// in, or where loc is that mount's root, the topmost stacked there.
func targetOf(ms []dynMount, r rootSpot, loc namespace.Loc) int {
	d := walkMount(ms, r.ns, loc)
	if d < 0 {
		return target(ms, r, cleanAbs(loc.Path))
	}
	if loc.Node != nil && loc.Node.ID() == loc.Mnt.FS.Root().ID() {
		d = stackTop(ms, d)
	}
	return d
}

// stackTop is the topmost of the mounts stacked on the root of ms[i], ms[i]
// itself when none is.
func stackTop(ms []dynMount, i int) int {
	for {
		up := -1
		for j, m := range ms {
			if m.parent == ms[i].id && m.ns == ms[i].ns && m.at == ms[i].at {
				up = j
			}
		}
		if up < 0 {
			return i
		}
		i = up
	}
}

// reached is the mounts of r's namespace a walk from r can reach, as Linux's
// path walk enters the topmost mount on a mount point: a mount is reached when
// the mount a walk is in at its mount point (the topmost of the deepest
// reached mounts at or above it, those under it at its own place counting) is
// its parent. A mount covered by one on an ancestor path, or on an ancestor's
// mount point, is not, until that one goes; nor is one cut off from r. A
// mount whose parent is not in the namespace is a root of it.
func reached(ms []dynMount, r rootSpot) map[int]bool {
	gone := cut(ms, r)
	in := map[int]bool{}
	var order []int
	for i, m := range ms {
		if m.ns == r.ns && !gone[i] {
			in[m.id] = true
			order = append(order, i)
		}
	}
	depth := func(p string) int {
		if p == "/" {
			return 0
		}
		return strings.Count(p, "/")
	}
	slices.SortStableFunc(order, func(a, b int) int { return depth(ms[a].at) - depth(ms[b].at) })
	vis := map[int]bool{}
	for k, i := range order {
		m := ms[i]
		if !in[m.parent] {
			vis[i] = true
			continue
		}
		best, bl := -1, -1
		for _, j := range order[:k] {
			if _, ok := below(m.at, ms[j].at); ok && vis[j] && len(ms[j].at) >= bl {
				best, bl = j, len(ms[j].at)
			}
		}
		vis[i] = best >= 0 && ms[best].id == m.parent
	}
	return vis
}

// rootOf is the index of the mount of namespace ns whose root a walk found at
// loc: the topmost at loc's path, else, for a held directory whose path is
// stale, the mount whose filesystem's root it is; -1 when loc is not a
// mount's root.
func rootOf(ms []dynMount, ns int, loc namespace.Loc) int {
	if i := walkMount(ms, ns, loc); i >= 0 && loc.Node != nil && loc.Node.ID() == loc.Mnt.FS.Root().ID() {
		return i
	}
	p := cleanAbs(loc.Path)
	loc.FS = mounted(loc.FS)
	for i := len(ms) - 1; i >= 0; i-- {
		m := ms[i]
		if m.ns != ns || m.at != p {
			continue
		}
		if m.mfs == nil || loc.FS == m.mfs || loc.Node != nil && loc.Node.ID() == m.mfs.Root().ID() {
			return i
		}
	}
	if loc.Node == nil {
		return -1
	}
	for i := len(ms) - 1; i >= 0; i-- {
		if m := ms[i]; m.ns == ns && m.mfs != nil && loc.FS == m.mfs && loc.Node.ID() == m.mfs.Root().ID() {
			return i
		}
	}
	return -1
}

// walkMount is the index of the mount of namespace ns a walk found loc in, -1
// when it names none of them.
func walkMount(ms []dynMount, ns int, loc namespace.Loc) int {
	if loc.Mnt == nil || loc.Mnt.ID == 0 {
		return -1
	}
	if i := indexOfID(ms, loc.Mnt.ID); i >= 0 && ms[i].ns == ns {
		return i
	}
	return -1
}

// mountOf is the index of the mount a walk from r found loc in, -1 if none.
func mountOf(ms []dynMount, r rootSpot, loc namespace.Loc) int {
	if i := rootOf(ms, r.ns, loc); i >= 0 {
		return i
	}
	if i := walkMount(ms, r.ns, loc); i >= 0 {
		return i
	}
	return mtop(ms, r, cleanAbs(loc.Path))
}

// mountByFS is the index of the mount of namespace ns (any, for -1) with
// filesystem fsys that the place p of it is in: the topmost of the deepest at
// or above p, else the last; -1 if none.
func mountByFS(ms []dynMount, ns int, fsys core.FileSystem, p string) int {
	fsys = mounted(fsys)
	raw := readonly.UnwrapFS(fsys)
	best, bl := -1, -1
	for i, m := range ms {
		if ns >= 0 && m.ns != ns || m.mfs == nil || m.mfs != fsys && m.rw != fsys && m.raw() != raw {
			continue
		}
		l := 0
		if _, ok := below(p, m.at); ok {
			l = len(m.at) + 1
		}
		if l >= bl {
			best, bl = i, l
		}
	}
	return best
}

// mountAt is where the mount id is attached, and in which mount namespace;
// false once it is unmounted.
func (fs *dfs) mountAt(id int) (at string, ns int, ok bool) {
	fs.dynMu.Lock()
	defer fs.dynMu.Unlock()
	i := indexOfID(fs.dynMounts, id)
	if i < 0 {
		return "", 0, false
	}
	return fs.dynMounts[i].at, fs.dynMounts[i].ns, true
}

func indexOfID(ms []dynMount, id int) int {
	return slices.IndexFunc(ms, func(m dynMount) bool { return m.id == id })
}

func hasChild(ms []dynMount, id int, skip map[int]bool) bool {
	for i, m := range ms {
		if m.parent == id && !skip[i] {
			return true
		}
	}
	return false
}

// subtree adds the mounts below ms[i] (its children, theirs...) to set.
func subtree(ms []dynMount, i int, set map[int]bool) {
	set[i] = true
	for j, m := range ms {
		if m.parent == ms[i].id && m.ns == ms[i].ns && !set[j] {
			subtree(ms, j, set)
		}
	}
}

// receivers is the mounts a propagation from ms[d] reaches: its peers and
// the slaves of its group, theirs in turn, d excluded.
func receivers(ms []dynMount, d int) []int {
	if ms[d].group == 0 {
		return nil
	}
	var out []int
	seen := map[int]bool{ms[d].group: true}
	groups := []int{ms[d].group}
	for len(groups) > 0 {
		g := groups[0]
		groups = groups[1:]
		for i, m := range ms {
			switch {
			case i == d:
			case m.group == g:
				out = append(out, i)
			case m.master == g && m.group == 0:
				out = append(out, i)
			case m.master == g && !seen[m.group]:
				seen[m.group] = true
				groups = append(groups, m.group)
			}
		}
	}
	return out
}

// corresponding is where in ms[r] the place p of ms[d] (a mount of the same
// filesystem) is, false when ms[r] does not show it.
func corresponding(ms []dynMount, d, r int, p string) (string, bool) {
	D, R := ms[d], ms[r]
	if D.sb != R.sb {
		return "", false
	}
	rel, ok := below(p, D.at)
	if !ok {
		return "", false
	}
	in, ok := below(joinRel(D.root, rel), R.root)
	if !ok {
		return "", false
	}
	return joinRel(R.at, in), true
}

// propagate copies the new mount tree tree (ms[tree[0]], mounted in ms[d],
// then the mounts below it, each after its parent) into every mount a
// propagation from d reaches and shows its mount point. A copy in a peer of
// d is a peer of its original; one in a slave receives from its original's
// group, and is a peer of the other copies of that original in that slave's
// own peer group if it has one. A slave receives from the nearest group up
// its chain that got a copy.
func (fs *dfs) propagate(ms []dynMount, d int, tree []int) []dynMount {
	if ms[d].group == 0 {
		return ms
	}
	type wave struct {
		group                 int
		copyGroup, copyMaster []int
	}
	first := wave{group: ms[d].group}
	inTree := map[int]bool{}
	for _, t := range tree {
		first.copyGroup = append(first.copyGroup, ms[t].group)
		first.copyMaster = append(first.copyMaster, ms[t].master)
		inTree[t] = true
	}
	waves := []wave{first}
	seen := map[int]bool{ms[d].group: true}
	end := len(ms)
	for len(waves) > 0 {
		w := waves[0]
		waves = waves[1:]
		made := false
		for i := 0; i < end; i++ {
			if i != d && !inTree[i] && ms[i].group == w.group {
				var ok bool
				if ms, ok = fs.copyTo(ms, d, tree, i, w.copyGroup, w.copyMaster); ok {
					made = true
				}
			}
		}
		from := w.copyMaster
		if made || w.group == ms[d].group {
			from = w.copyGroup
		}
		for i := 0; i < end; i++ {
			m := ms[i]
			switch {
			case m.master != w.group || inTree[i]:
			case m.group == 0:
				ms, _ = fs.copyTo(ms, d, tree, i, make([]int, len(tree)), from)
			case !seen[m.group]:
				seen[m.group] = true
				groups := make([]int, len(tree))
				for k := range groups {
					groups[k] = fs.newGroup()
				}
				waves = append(waves, wave{m.group, groups, from})
			}
		}
	}
	return ms
}

// copyTo mounts a copy of the tree tree (as propagate takes it) at the place
// in ms[r] corresponding to where its top is in ms[d], if r shows it, each
// copy in the peer group groups names receiving from the one masters names.
func (fs *dfs) copyTo(ms []dynMount, d int, tree []int, r int, groups, masters []int) ([]dynMount, bool) {
	top := ms[tree[0]]
	at, ok := corresponding(ms, d, r, top.at)
	if !ok {
		return ms, false
	}
	R := ms[r]
	ids := map[int]int{}
	across := fs.mntOwner[R.ns] != fs.mntOwner[ms[d].ns]
	for k, t := range tree {
		o := ms[t]
		c := o
		if across {
			c.lockTree() // as attach_recursive_mnt, into a namespace of another user namespace
		}
		rel, _ := below(o.at, top.at)
		c.id, c.ns, c.at = fs.newMntID(), R.ns, joinRel(at, rel)
		c.group, c.master = groups[k], masters[k]
		c.parent = ids[o.parent]
		c.pt.Path = c.at
		if k == 0 {
			c.lock &^= lockMnt
			c.parent = R.id
			c.pt = namespace.Loc{Path: at}
			if o.pt.Node != nil {
				c.pt.FS, c.pt.Node = R.mfs, o.pt.Node
				if c.pt.FS == nil {
					c.pt.FS = o.pt.FS
				}
			}
		}
		ids[o.id] = c.id
		c.release = o.keep()
		c.pin()
		ms = append(ms, c)
	}
	return ms, true
}

// bindTree copies the mounts below ms[s] that a recursive bind of the place
// src of ms[s] takes, after the bind ms[top] of it: those mounted at or below
// src, each after its parent, but an unbindable one and those below it and a
// bound mount namespace file, as Linux's copy_tree. It returns ms with the
// copies and the bind's tree, top first.
func (fs *dfs) bindTree(ms []dynMount, s int, src string, top int) ([]dynMount, []int) {
	skip := map[int]bool{top: true}
	for j, m := range ms {
		if j == s || m.ns != ms[s].ns {
			continue
		}
		if _, ok := below(m.at, src); m.parent == ms[s].id && !ok || m.unbindable || mntNsFile(m) {
			skip[j] = true
		}
	}
	subs := preorder(ms, s, skip)[1:]
	ids := map[int]int{ms[s].id: ms[top].id}
	tree := []int{top}
	for _, j := range subs {
		o := ms[j]
		c := o
		rel, _ := below(o.at, src)
		c.id, c.parent, c.ns = fs.newMntID(), ids[o.parent], ms[top].ns
		c.at = joinRel(ms[top].at, rel)
		c.pt.Path = c.at
		if o.parent == ms[s].id && o.pt.Node != nil {
			c.pt.FS = ms[top].mfs
		}
		c.release = o.keep()
		c.pin()
		ids[o.id] = c.id
		tree = append(tree, len(ms))
		ms = append(ms, c)
	}
	return ms, tree
}

// mntNsFile is whether m binds a mount namespace file.
// lockedBelow is whether a locked mount is on the place src of ms[s] or
// below it, which a bind of src alone would uncover (has_locked_children).
func lockedBelow(ms []dynMount, s int, src string) bool {
	for _, m := range ms {
		if _, ok := below(m.at, src); ok && m.parent == ms[s].id && m.ns == ms[s].ns && m.lock&lockMnt != 0 {
			return true
		}
	}
	return false
}

func mntNsFile(m dynMount) bool {
	return m.desc.fstype == "nsfs" && strings.HasPrefix(m.root, "mnt:")
}

// umountSet is what an umount of ms[i] takes, i included: the mounts below
// it for a detach, and each copy that a propagation from the parent of one
// of them reaches at its place that has no mounts of its own but those taken.
func umountSet(ms []dynMount, i int, detach bool) map[int]bool {
	set := map[int]bool{}
	if detach {
		subtree(ms, i, set)
	} else {
		set[i] = true
	}
	for changed := true; changed; {
		changed = false
		for _, j := range sortedKeys(set) {
			p := indexOfID(ms, ms[j].parent)
			if p < 0 || ms[p].ns != ms[j].ns {
				continue
			}
			for _, r := range receivers(ms, p) {
				at, ok := corresponding(ms, p, r, ms[j].at)
				if !ok {
					continue
				}
				c := -1
				for k, m := range ms {
					if m.parent == ms[r].id && m.at == at && !m.base {
						c = k
					}
				}
				if c >= 0 && !set[c] && !hasChild(ms, ms[c].id, set) {
					set[c] = true
					changed = true
				}
			}
		}
	}
	return set
}

// preorder is ms[i] and the mounts below it, each before the mounts on it and
// those in slice order, leaving out skip's and theirs.
func preorder(ms []dynMount, i int, skip map[int]bool) []int {
	out := []int{i}
	for j, m := range ms {
		if m.parent == ms[i].id && m.ns == ms[i].ns && j != i && !skip[j] {
			out = append(out, preorder(ms, j, skip)...)
		}
	}
	return out
}

// pivotMounts is ms after a pivot_root(new_root, put_old) in namespace ns by a
// process whose root is root, nl and ol being where the walks of new_root and
// put_old ended, as Linux's: the mount new_root is the root of takes the old
// root mount's place, and the old root mount goes onto put_old, which is at
// or below new_root. The mounts keep the run's coordinates, the process root
// being where the new root mount is: the new root's stay where they are, and
// the old root's move below put_old. A mount and the one under it at one
// place keep their order, so a view stacks them the same way, and the old
// root, on put_old, comes before the mounts below a new root it is put on, as
// a walk from that root reaches those rather than the old root's.
func pivotMounts(ms []dynMount, r rootSpot, root, nl, ol namespace.Loc) ([]dynMount, lxErrno) {
	ns := r.ns
	ri, ni, oi := mountOf(ms, r, root), mountOf(ms, r, nl), mountOf(ms, r, ol)
	if ri < 0 || ni < 0 || oi < 0 {
		return nil, lxEINVAL
	}
	shared := func(id int) bool {
		j := indexOfID(ms, id)
		return j >= 0 && ms[j].ns == ns && ms[j].group != 0
	}
	if ms[oi].group != 0 || shared(ms[ni].parent) || shared(ms[ri].parent) {
		return nil, lxEINVAL
	}
	if ms[ni].lock&lockMnt != 0 {
		return nil, lxEINVAL
	}
	if ni == ri || oi == ri {
		return nil, lxEBUSY
	}
	if rootOf(ms, ns, root) != ri || rootOf(ms, ns, nl) != ni {
		return nil, lxEINVAL // not a mount point
	}
	inRoot, inNew := map[int]bool{}, map[int]bool{}
	subtree(ms, ri, inRoot)
	subtree(ms, ni, inNew)
	put, from := cleanAbs(ol.Path), ms[ri].at
	if _, ok := below(put, ms[ni].at); !ok || !inNew[oi] || !inRoot[ni] {
		return nil, lxEINVAL
	}
	newSeq, oldSeq := preorder(ms, ni, nil), preorder(ms, ri, inNew)
	seq := slices.Concat(newSeq, oldSeq)
	if put == ms[ni].at {
		seq = slices.Concat(newSeq[:1], oldSeq, newSeq[1:])
	}
	out := make([]dynMount, 0, len(ms))
	for i, m := range ms {
		if !inRoot[i] {
			out = append(out, m)
		}
	}
	for _, i := range seq {
		m := ms[i]
		switch i {
		case ri:
			m.parent = ms[oi].id
			m.lock &^= lockMnt
		case ni:
			m.parent = ms[ri].parent
			m.lock |= ms[ri].lock & lockMnt // the new root takes the old one's lock
		}
		if !inNew[i] {
			if rel, ok := below(m.at, from); ok {
				m.at = joinRel(put, rel)
				m.pt.Path = m.at
			}
		}
		out = append(out, m)
	}
	return out, 0
}

// moveTree is ms after an MS_MOVE, by a task whose root is r, of the mount
// ms[oi], with the mounts below it, onto pt, as Linux's do_move_mount: the
// mount must be a mount of the namespace attached to a parent that is not
// shared, a shared destination takes no unbindable mount, and a mount cannot
// move below itself (ELOOP). The moved tree goes after the mounts already at
// its new place, which it stacks on, and propagates from where it is
// mounted. dynMu held.
func (fs *dfs) moveTree(ms []dynMount, r rootSpot, oi int, pt namespace.Loc) ([]dynMount, lxErrno) {
	ns := r.ns
	if oi < 0 {
		return nil, lxEINVAL
	}
	p := indexOfID(ms, ms[oi].parent)
	if p < 0 || ms[p].ns != ns || ms[p].group != 0 {
		return nil, lxEINVAL
	}
	to := cleanAbs(pt.Path)
	d := targetOf(ms, r, pt)
	if d < 0 {
		return nil, lxEINVAL
	}
	if ms[d].at == to {
		pt = namespace.Loc{Path: to} // on a mount's root, which each view places
	}
	in := map[int]bool{}
	subtree(ms, oi, in)
	if ms[d].group != 0 && slices.ContainsFunc(sortedKeys(in), func(i int) bool { return ms[i].unbindable }) {
		return nil, lxEINVAL
	}
	if in[d] {
		return nil, lxELOOP
	}
	tree := preorder(ms, oi, nil)
	from := ms[oi].at
	out := make([]dynMount, 0, len(ms))
	for i, m := range ms {
		if !in[i] {
			out = append(out, m)
		}
	}
	dest := indexOfID(out, ms[d].id)
	moved := make([]int, 0, len(tree))
	for _, i := range tree {
		m := ms[i]
		rel, _ := below(m.at, from)
		m.at = joinRel(to, rel)
		m.pt.Path = m.at
		if i == oi {
			m.parent, m.pt = ms[d].id, pt
			m.pin()
		}
		if out[dest].group != 0 && m.group == 0 {
			m.group = fs.newGroup()
		}
		moved = append(moved, len(out))
		out = append(out, m)
	}
	return fs.propagate(out, dest, moved), 0
}

func sortedKeys(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for i := range set {
		out = append(out, i)
	}
	slices.Sort(out)
	return out
}

// dropRecs splits ms into the records kept and those in drop. A peer group
// left with no member passes its slaves to its master, as Linux's
// umount_tree leaves them, or makes them private when it had none.
func dropRecs(ms []dynMount, drop func(int, dynMount) bool) (kept, gone []dynMount) {
	for i, m := range ms {
		if drop(i, m) {
			gone = append(gone, m)
		} else {
			kept = append(kept, m)
		}
	}
	for changed := len(gone) > 0; changed; {
		changed = false
		for _, r := range gone {
			if r.group == 0 || slices.ContainsFunc(kept, func(k dynMount) bool { return k.group == r.group }) {
				continue
			}
			for j := range kept {
				if kept[j].master == r.group {
					kept[j].master = r.master
					changed = true
				}
			}
		}
	}
	return kept, gone
}

// makeSlave makes ms[i] a slave of its peer group, as Linux's do_make_slave:
// one with no peers keeps its own master (none makes it private) and passes
// its slaves to that master.
func makeSlave(ms []dynMount, i int) {
	g, master := ms[i].group, ms[i].master
	if g == 0 {
		return
	}
	ms[i].group = 0
	for j, m := range ms {
		if j != i && m.group == g {
			ms[i].master = g
			return
		}
	}
	for j := range ms {
		if ms[j].master == g {
			ms[j].master = master
		}
	}
}

// changePropagation serves mount(2) with a propagation flag: the target must
// be a mount's root, and MS_REC changes the mounts below it too.
func (g *dguest) changePropagation(tgtAddr, flags uint64) int64 {
	typ := flags &^ (msRec | msSilent)
	switch typ {
	case msShared, msSlave, msPrivate, msUnbindable:
	default:
		return sErr(lxEINVAL)
	}
	if !g.mayMount() {
		return sErr(lxEPERM)
	}
	loc, e := g.lookupLoc(lxAtFdcwd, tgtAddr, true)
	if e != 0 {
		return sErr(e)
	}
	fs := g.dfs
	fs.dynMu.Lock()
	defer fs.dynMu.Unlock()
	ms := slices.Clone(fs.dynMounts)
	i := rootOf(ms, g.mntns(), loc)
	if i < 0 {
		return sErr(lxEINVAL)
	}
	set := map[int]bool{i: true}
	if flags&msRec != 0 {
		subtree(ms, i, set)
	}
	for _, j := range sortedKeys(set) {
		switch typ {
		case msShared:
			if ms[j].group == 0 {
				ms[j].group = fs.newGroup()
			}
			ms[j].unbindable = false
		default:
			makeSlave(ms, j)
			if typ != msSlave {
				ms[j].master = 0
				ms[j].unbindable = typ == msUnbindable
			}
		}
	}
	fs.dynMounts = ms
	return 0
}

// baseMounts records the mounts every view of the root namespace makes
// itself. They start private, as the kernel makes them and a container's
// are: no init system has made them shared, so a new mount namespace's copy
// of them receives nothing from the root namespace until a mount is made
// shared. dynMu held.
func (fs *dfs) baseMounts() {
	type base struct {
		parent int
		at     string
		mfs    core.FileSystem
		desc   mntDesc
	}
	const pseudo = "rw,nosuid,nodev,noexec,relatime"
	list := []base{
		{-1, "/", fs.overlay, mntDesc{fstype: "overlay", source: "overlay", opts: "rw,relatime", super: "rw"}},
		{0, "/proc", nil, mntDesc{fstype: "proc", source: "proc", opts: pseudo, super: "rw", dev: devProc}},
		{0, "/sys", nil, mntDesc{fstype: "sysfs", source: "sysfs", opts: "ro,nosuid,nodev,noexec,relatime", super: "ro", dev: devSys}},
		{2, cgRoot, nil, mntDesc{fstype: "cgroup2", source: "cgroup2", opts: "ro,nosuid,nodev,noexec,relatime", super: "rw,nsdelegate", dev: devCgroup}},
		{0, "/dev", nil, mntDesc{fstype: "devtmpfs", source: "devtmpfs", opts: "rw,nosuid,relatime", super: "rw,mode=755", dev: devDevtmp}},
		{4, "/dev/pts", nil, mntDesc{fstype: "devpts", source: "devpts", opts: "rw,nosuid,noexec,relatime", super: "rw,gid=5,mode=620,ptmxmode=000", dev: devPts}},
	}
	if shm := fs.shmFS(); shm != nil {
		list = append(list, base{4, "/dev/shm", shm, mntDesc{fstype: "tmpfs", source: "shm", opts: "rw,nosuid,nodev", super: "rw"}})
	}
	for _, b := range fs.binds {
		list = append(list, base{-2, b.at, b.mfs, mntDesc{fstype: fsTypeName(b.mfs), source: "none", opts: mntOpts(core.IsReadOnly(b.mfs), 0), super: "rw"}})
	}
	var ids []int
	for _, b := range list {
		m := dynMount{at: cleanAbs(b.at), mfs: b.mfs, base: true, id: fs.newMntID(), root: "/", desc: b.desc,
			flags: optFlags(b.desc.opts), release: func() {}, keep: func() func() { return func() {} }}
		m.sb, m.home = m.id, m.at
		switch {
		case b.parent >= 0:
			m.parent = ids[b.parent]
		case b.parent == -2:
			if p := mtop(fs.dynMounts, nsRoot(fs.dynMounts, 0), path.Dir(m.at)); p >= 0 {
				m.parent = fs.dynMounts[p].id
			}
		}
		ids = append(ids, m.id)
		fs.dynMounts = append(fs.dynMounts, m)
	}
}

// optFlags is the per-mount flags mountinfo options name.
func optFlags(opts string) uint64 {
	var f uint64
	for _, o := range strings.Split(opts, ",") {
		f |= map[string]uint64{"nosuid": msNosuid, "nodev": msNodev, "noexec": msNoexec}[o]
	}
	return f
}

// fsTypeName is the filesystem type mountinfo names for mfs, by its statfs
// magic.
func fsTypeName(mfs core.FileSystem) string {
	if sf, ok := mfs.(core.StatFSer); ok {
		if st, err := sf.StatFS(mfs.Root()); err == nil {
			switch uint64(st.Type) {
			case tmpfsMagic:
				return "tmpfs"
			case lxOverlayfsMagic:
				return "overlay"
			case procMagic:
				return "proc"
			case sysfsMagic:
				return "sysfs"
			case nsfsMagic:
				return "nsfs"
			}
		}
	}
	return "none"
}

// mntOpts is the per-mount options a mount, read-only or not, with flags
// shows.
func mntOpts(ro bool, flags uint64) string {
	o := "rw"
	if ro {
		o = "ro"
	}
	for _, f := range []struct {
		bit  uint64
		name string
	}{{2, "nosuid"}, {4, "nodev"}, {8, "noexec"}, {0x400, "noatime"}, {0x800, "nodiratime"}} {
		if flags&f.bit != 0 {
			o += "," + f.name
		}
	}
	if flags&(0x400|0x1000000) == 0 {
		o += ",relatime"
	}
	return o
}

// mountTable is /proc/<pid>/mountinfo (or, info false, /proc/<pid>/mounts)
// of p: the mounts of its namespace at or below its root, the mount points
// relative to that root. A root in a mount is reached from: that mount and
// the mounts below it, as Linux shows only those with a path from the root,
// covered or not (a root a chroot put on a mount stacked on the old root).
func (g *dguest) mountTable(p *dguest, info bool) []byte {
	fs := g.dfs
	ns := p.mntns()
	root := "/"
	r := p.rootLoc()
	if r.Node != nil {
		root = cleanAbs(r.Path)
	}
	fs.dynMu.Lock()
	ms := fs.dynMounts
	fs.dynMu.Unlock()
	var under map[int]bool
	if r.Node != nil {
		if top := mountByFS(ms, ns, r.FS, root); top >= 0 {
			under = map[int]bool{}
			subtree(ms, top, under)
		}
	}
	var b bytes.Buffer
	for i, m := range ms {
		if m.ns != ns || under != nil && !under[i] {
			continue
		}
		rel, ok := below(m.at, root)
		if !ok {
			continue
		}
		mp := mangle(joinRel("/", rel))
		if !info {
			opts := m.desc.opts
			for _, o := range strings.Split(m.desc.super, ",") {
				if o != "rw" && o != "ro" && o != "" {
					opts += "," + o
				}
			}
			fmt.Fprintf(&b, "%s %s %s %s 0 0\n", mangle(m.desc.source), mp, m.desc.fstype, opts)
			continue
		}
		dev := m.desc.dev
		if dev == 0 && m.mfs != nil {
			dev = m.mfs.Root().ID().Dev
		}
		fmt.Fprintf(&b, "%d %d %d:%d %s %s %s", m.id, m.parent, lxMajor(dev), lxMinor(dev), mangle(m.root), mp, m.desc.opts)
		if m.group != 0 {
			b.WriteString(" shared:" + strconv.Itoa(m.group))
		}
		if m.master != 0 {
			b.WriteString(" master:" + strconv.Itoa(m.master))
			if dom := dominating(ms, m.master, ns, root); dom != 0 && dom != m.master {
				b.WriteString(" propagate_from:" + strconv.Itoa(dom))
			}
		}
		if m.unbindable {
			b.WriteString(" unbindable")
		}
		fmt.Fprintf(&b, " - %s %s %s\n", m.desc.fstype, mangle(m.desc.source), m.desc.super)
	}
	return b.Bytes()
}

// dominating is the nearest group up the master chain from group that has a
// member in namespace ns at or below root, 0 if none, as Linux's
// get_dominating_id.
func dominating(ms []dynMount, group, ns int, root string) int {
	seen := map[int]bool{}
	for group != 0 && !seen[group] {
		seen[group] = true
		next := 0
		for _, m := range ms {
			if m.group != group {
				continue
			}
			if _, ok := below(m.at, root); ok && m.ns == ns {
				return group
			}
			next = m.master
		}
		group = next
	}
	return 0
}

// mangle escapes a mountinfo field as Linux's seq_escape does.
func mangle(s string) string {
	if !strings.ContainsAny(s, " \t\n\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case ' ', '\t', '\n', '\\':
			fmt.Fprintf(&b, "\\%03o", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
