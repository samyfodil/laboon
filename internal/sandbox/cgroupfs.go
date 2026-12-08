//go:build darwin || linux || windows

package sandbox

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// cgStore is the sandbox's writable cgroup v2 hierarchy under /sys/fs/cgroup. A
// container runtime (crun under podman) creates the container's cgroup with
// mkdir, configures it through its control files and moves the container's
// process into it through cgroup.procs. Every process belongs to one cgroup
// (pstate.cg), which fork and clone inherit and /proc/<pid>/cgroup reports.
// The pids controller is real: pids.current counts a cgroup's subtree's tasks
// and pids.max bounds them at fork and clone. The other controllers' files
// are recorded and read back, and nothing is throttled. It is one hierarchy
// shared by every process of the sandbox, guarded for concurrent syscalls,
// and lives in the shared dfs rather than a per-guest namespace. Its lock is
// taken after dfs.mu, which guards the processes' membership.
//
// Its directories and files keep an owner, as kernfs does, so a subtree can be
// delegated (Documentation/admin-guide/cgroup-v2.rst, "Delegation"): chown
// gives a user a cgroup's directory and its cgroup.procs, and that user then
// creates cgroups below it, which it owns, and moves processes between them,
// as far as it may write the common ancestor's cgroup.procs. Its mounts are
// nsdelegate's: a cgroup namespace's root keeps its resource files from the
// processes inside.
type cgStore struct {
	fs     *dfs
	mu     sync.Mutex
	dirs   map[string]*cgGroup // by guest path; cgRoot is the hierarchy root
	root   *cgGroup
	nextID int
}

type cgGroup struct {
	path    string
	id      int // names its cgroup namespace, for one rooted here
	parent  *cgGroup
	subdirs map[string]*cgGroup
	files   map[string]string // control-file values the guest wrote
	pidsMax int64             // pids.max; -1 is "max"
	fixed   bool              // pids.max was set by the run, not the guest's to change
	events  uint64            // pids.events max: forks refused by this cgroup's or a descendant's pids.max
	pending int               // forks and clones by its processes not yet done
	dir     cgAttr            // its directory's owner and mode
	made    [2]uint32         // its creator's fsuid and fsgid, its files' owner until chowned
	fattr   map[string]cgAttr // its files chowned since: by name
}

// cgAttr is a cgroup directory's or control file's owner and mode.
type cgAttr struct{ uid, gid, mode uint32 }

// fileAttr is the owner and mode of g's control file name, of default mode perm.
func (g *cgGroup) fileAttr(name string, perm uint32) cgAttr {
	if a, ok := g.fattr[name]; ok {
		return a
	}
	return cgAttr{g.made[0], g.made[1], perm}
}

// cgNsDelegatable are the files a cgroup namespace's root keeps writable to
// the processes in it (CFTYPE_NS_DELEGATABLE).
var cgNsDelegatable = map[string]bool{"cgroup.procs": true, "cgroup.threads": true, "cgroup.subtree_control": true}

const cgRoot = "/sys/fs/cgroup"

// cgDirPerm is the root cgroup directory's mode.
const cgDirPerm = 0o755

func newCGStore(fs *dfs) *cgStore {
	root := newCGGroup(cgRoot, nil, 0)
	return &cgStore{fs: fs, dirs: map[string]*cgGroup{cgRoot: root}, root: root, nextID: 1}
}

func newCGGroup(p string, parent *cgGroup, id int) *cgGroup {
	return &cgGroup{path: p, id: id, parent: parent, subdirs: map[string]*cgGroup{}, files: map[string]string{}, pidsMax: -1, dir: cgAttr{mode: cgDirPerm}, fattr: map[string]cgAttr{}}
}

// rel is g's path in the hierarchy as seen from the cgroup namespace rooted
// at ns, as /proc/<pid>/cgroup shows it: "/.." climbs above that root.
func (g *cgGroup) rel(ns *cgGroup) string {
	up := ""
	for b := ns.path; b != "/"; b = path.Dir(b) {
		if g.path == b {
			return "/" + strings.TrimSuffix(up, "/")
		}
		if strings.HasPrefix(g.path, b+"/") {
			return "/" + up + g.path[len(b)+1:]
		}
		up += "../"
	}
	return "/"
}

func (g *cgGroup) under(a *cgGroup) bool {
	for c := g; c != nil; c = c.parent {
		if c == a {
			return true
		}
	}
	return false
}

// cgOf is ps's cgroup. The caller holds dfs.mu.
func (s *cgStore) cgOf(ps *pstate) *cgGroup {
	if ps.cg == nil {
		return s.root
	}
	return ps.cg
}

// cgOfLocked is cgOf for a caller not holding dfs.mu.
func (s *cgStore) cgOfLocked(ps *pstate) *cgGroup {
	s.fs.mu.Lock()
	defer s.fs.mu.Unlock()
	return s.cgOf(ps)
}

// cgroupOfFd is the cgroup a descriptor of its directory on a cgroup2 mount
// names, for CLONE_INTO_CGROUP; EBADF for any other descriptor.
func (g *dguest) cgroupOfFd(fd uint64) (*cgGroup, lxErrno) {
	d, ok := g.ft.get(int(fd))
	if !ok || !d.isDir {
		return nil, lxEBADF
	}
	p := d.name()
	at, mfs := g.vns().MountOf(p)
	root, ok := cgroupFS(mfs)
	if !ok {
		return nil, lxEBADF
	}
	s := g.dfs.cgStore()
	s.mu.Lock()
	defer s.mu.Unlock()
	cg := s.dirs[root+strings.TrimSuffix(p[len(at):], "/")]
	if cg == nil {
		return nil, lxENODEV
	}
	return cg, 0
}

// cgNs is a cgroup namespace: the cgroup it is rooted at and the user
// namespace it was made in.
type cgNs struct {
	root  *cgGroup
	owner *userNs
}

// group is the cgroup ns is rooted at, nil for the initial namespace.
func (ns *cgNs) group() *cgGroup {
	if ns == nil {
		return nil
	}
	return ns.root
}

// userns is the user namespace ns was made in.
func (ns *cgNs) userns() *userNs {
	if ns == nil {
		return nil
	}
	return ns.owner
}

// cgNsOf is the root of cgroup namespace ns, nil being the hierarchy's.
func (s *cgStore) cgNsOf(ns *cgGroup) *cgGroup {
	if ns == nil {
		return s.root
	}
	return ns
}

// tasks is how many tasks ps counts as in a pids cgroup: its threads, a
// leader that exited before them, or the zombie it is until it is reaped.
// The caller holds dfs.mu.
func tasks(ps *pstate) int {
	switch {
	case ps.zombie:
		return 1
	case ps.leaderGone:
		return ps.threads + 1
	}
	return max(ps.threads, 1)
}

// counts is the tasks in each cgroup's subtree, those of clones in flight
// with them. The caller holds dfs.mu and s.mu.
func (s *cgStore) counts() map[*cgGroup]int {
	m := map[*cgGroup]int{}
	for _, ps := range s.fs.pt {
		n := tasks(ps)
		for g := s.cgOf(ps); g != nil; g = g.parent {
			m[g] += n
		}
	}
	for _, g := range s.dirs {
		if g.pending > 0 {
			for a := g; a != nil; a = a.parent {
				m[a] += g.pending
			}
		}
	}
	return m
}

// taskSlot is a place reserveTask holds for a task being created.
type taskSlot struct {
	g    *cgGroup
	held bool
}

// reserveTask holds a place for a task ps is about to create, in its cgroup
// (or into, CLONE_INTO_CGROUP's) and each above it, as the pids controller
// charges a fork: past a pids.max on the way it fails, and that cgroup and
// those above it count the refusal in pids.events. The place is given up by
// charged, in the critical section that registers the new task, so the task
// counts once, or once the clone failed.
func (fs *dfs) reserveTask(ps *pstate, into *cgGroup) (*taskSlot, bool) {
	s := fs.cgStore()
	fs.mu.Lock()
	defer fs.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.cgOf(ps)
	if into != nil {
		g = into
	}
	limited := false
	for a := g; a != nil; a = a.parent {
		limited = limited || a.pidsMax >= 0
	}
	if limited {
		m := s.counts()
		for a := g; a != nil; a = a.parent {
			if a.pidsMax >= 0 && int64(m[a])+1 > a.pidsMax {
				for b := a; b != nil; b = b.parent {
					b.events++
				}
				return nil, false
			}
		}
	}
	g.pending++
	return &taskSlot{g: g, held: true}, true
}

// charged gives up t's place, once its task is registered or its clone failed.
func (s *cgStore) charged(t *taskSlot) {
	if t == nil {
		return
	}
	s.mu.Lock()
	if t.held {
		t.held = false
		t.g.pending--
	}
	s.mu.Unlock()
}

// setMaxTasks sets the root cgroup's pids.max for the run (Config.MaxTasks).
func (s *cgStore) setMaxTasks(n int) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	s.root.pidsMax, s.root.fixed = int64(n), true
	s.mu.Unlock()
}

// change creates (mkdir, with mode) or removes (rmdir) the cgroup at gp, a
// proper path under cgRoot, for w, who must be able to write its parent
// directory. A new cgroup and its files are w's, as cgroup_kn_set_ugid makes
// them. A cgroup with a live process in it is busy, as Linux's is.
func (s *cgStore) change(w *dguest, gp string, create bool, mode uint32) lxErrno {
	parent, name := path.Dir(gp), path.Base(gp)
	s.fs.mu.Lock()
	defer s.fs.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.dirs[parent]
	if p == nil {
		return lxENOENT // the parent cgroup does not exist
	}
	if c, ok := dacCredOf(&w.ps.cred); ok && !dacPermits(&c, p.dir.uid, p.dir.gid, p.dir.mode, true, mayWrite|mayExec) {
		return lxEACCES
	}
	if create {
		if p.subdirs[name] != nil {
			return lxEEXIST
		}
		g := newCGGroup(gp, p, s.nextID)
		c := &w.ps.cred
		g.made = [2]uint32{c.fsuid, c.fsgid}
		g.dir = cgAttr{c.fsuid, c.fsgid, mode & 0o7777}
		s.nextID++
		p.subdirs[name] = g
		s.dirs[gp] = g
		return 0
	}
	g := p.subdirs[name]
	if g == nil {
		return lxENOENT
	}
	if len(g.subdirs) != 0 {
		return lxENOTEMPTY
	}
	for _, ps := range s.fs.pt {
		if !ps.zombie && s.cgOf(ps) == g {
			return lxEBUSY
		}
	}
	delete(p.subdirs, name)
	delete(s.dirs, gp)
	return 0
}

// cgroupDir is the pnode the /sys/fs/cgroup mount and pseudoOpen resolve
// through; both walk it with child/kids, which consult the shared store so a
// created cgroup and its control files appear to every process.
func cgroupDir(s *cgStore) *pnode { return s.dirNode(cgRoot) }

func (s *cgStore) dirNode(gp string) *pnode {
	return &pnode{
		kind: pDir, perm: cgDirPerm, owned: true,
		look:  func(name string) *pnode { return s.child(gp, name) },
		kids:  func() []pchild { return s.children(gp) },
		attr:  func() (uint32, uint32, uint32) { return s.attrOf(gp, "", cgDirPerm) },
		chown: func(uid, gid uint32) error { return s.chown(gp, "", cgDirPerm, uid, gid) },
	}
}

// attrOf is the owner and mode of gp's directory (name "") or its control
// file name, of default mode perm.
func (s *cgStore) attrOf(gp, name string, perm uint32) (uid, gid, mode uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := cgAttr{mode: perm}
	if g := s.dirs[gp]; g != nil {
		if name == "" {
			a = g.dir
		} else {
			a = g.fileAttr(name, perm)
		}
	}
	return a.uid, a.gid, a.mode
}

// chown gives gp's directory (name "") or its control file name another
// owner, the caller having been found allowed to.
func (s *cgStore) chown(gp, name string, perm, uid, gid uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.dirs[gp]
	if g == nil {
		return lxErr(lxENOENT)
	}
	if name == "" {
		g.dir.uid, g.dir.gid = uid, gid
		return nil
	}
	a := g.fileAttr(name, perm)
	a.uid, a.gid = uid, gid
	g.fattr[name] = a
	return nil
}

// nsRootFile refuses a write to g's file name, opened by by, when g is the
// root of the cgroup namespace it was opened in and the file is not one the
// namespace may write (nsdelegate). The caller holds dfs.mu.
func (s *cgStore) nsRootFile(g *cgGroup, by *opener, name string) lxErrno {
	if by.cgns == g && !cgNsDelegatable[name] {
		return lxEPERM
	}
	return 0
}

func (s *cgStore) child(gp, name string) *pnode {
	s.mu.Lock()
	g := s.dirs[gp]
	sub := g != nil && g.subdirs[name] != nil
	s.mu.Unlock()
	if sub {
		return s.dirNode(path.Join(gp, name))
	}
	if _, ok := cgFiles[name]; ok {
		return s.fileNode(gp, name)
	}
	return nil
}

func (s *cgStore) children(gp string) []pchild {
	out := make([]pchild, 0, len(cgFileNames))
	for _, name := range cgFileNames {
		out = append(out, pchild{name, s.fileNode(gp, name)})
	}
	s.mu.Lock()
	var subs []string
	if g := s.dirs[gp]; g != nil {
		for name := range g.subdirs {
			subs = append(subs, name)
		}
	}
	s.mu.Unlock()
	sort.Strings(subs)
	for _, name := range subs {
		out = append(out, pchild{name, s.dirNode(path.Join(gp, name))})
	}
	return out
}

func (s *cgStore) fileNode(gp, name string) *pnode {
	spec := cgFiles[name]
	perm := uint32(0o444)
	if spec.write || spec.put != nil {
		perm = 0o644
	}
	n := &pnode{kind: pFile, perm: perm, write: spec.write || spec.put != nil, owned: true,
		attr:  func() (uint32, uint32, uint32) { return s.attrOf(gp, name, perm) },
		chown: func(uid, gid uint32) error { return s.chown(gp, name, perm, uid, gid) },
	}
	n.gen = func(r *dguest) []byte {
		switch {
		case spec.live != nil:
			s.fs.mu.Lock()
			defer s.fs.mu.Unlock()
			s.mu.Lock()
			defer s.mu.Unlock()
			if g := s.dirs[gp]; g != nil {
				return []byte(spec.live(s, g, r))
			}
			return nil
		case spec.gen != nil:
			return []byte(spec.gen())
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if g := s.dirs[gp]; g != nil {
			if v, ok := g.files[name]; ok {
				return []byte(v)
			}
		}
		return []byte(spec.def)
	}
	switch {
	case spec.put != nil:
		n.put = func(w *dguest, by *opener, b []byte) lxErrno {
			s.fs.mu.Lock()
			defer s.fs.mu.Unlock()
			s.mu.Lock()
			defer s.mu.Unlock()
			g := s.dirs[gp]
			if g == nil {
				return lxENODEV
			}
			if e := s.nsRootFile(g, by, name); e != 0 {
				return e
			}
			return spec.put(s, g, w, by, strings.TrimSpace(string(b)))
		}
	case spec.write:
		n.put = func(_ *dguest, by *opener, b []byte) lxErrno {
			s.fs.mu.Lock()
			defer s.fs.mu.Unlock()
			s.mu.Lock()
			defer s.mu.Unlock()
			g := s.dirs[gp]
			if g == nil {
				return lxENODEV
			}
			if e := s.nsRootFile(g, by, name); e != 0 {
				return e
			}
			g.files[name] = string(b)
			return 0
		}
	}
	return n
}

// cgFile is a cgroup v2 control file: its default content, whether the guest
// may write it (a written value is recorded and read back), a generator for
// host-derived values, and for a file of the process tree's state (live,
// put) its reader and writer, run under dfs.mu and the store's lock.
type cgFile struct {
	def   string
	write bool
	gen   func() string
	live  func(s *cgStore, g *cgGroup, r *dguest) string
	put   func(s *cgStore, g *cgGroup, w *dguest, by *opener, v string) lxErrno
}

var cgFiles = map[string]cgFile{
	"cgroup.controllers":     {def: "cpuset cpu io memory pids\n"},
	"cgroup.subtree_control": {write: true},
	"cgroup.type":            {def: "domain\n"},
	"cgroup.procs":           {live: (*cgStore).procsOf, put: (*cgStore).moveProc},
	"cgroup.threads":         {live: (*cgStore).threadsOf, put: (*cgStore).moveThread},
	"cgroup.events":          {live: (*cgStore).eventsOf},
	"cgroup.stat":            {live: (*cgStore).statOf},
	"cgroup.freeze":          {def: "0\n", write: true},
	"cgroup.max.depth":       {def: "max\n", write: true},
	"cgroup.max.descendants": {def: "max\n", write: true},
	"cpu.max":                {def: "max 100000\n", write: true},
	"cpu.max.burst":          {def: "0\n", write: true},
	"cpu.weight":             {def: "100\n", write: true},
	"cpu.idle":               {def: "0\n", write: true},
	"cpu.stat":               {def: "usage_usec 0\nuser_usec 0\nsystem_usec 0\nnr_periods 0\nnr_throttled 0\nthrottled_usec 0\n"},
	"io.max":                 {write: true},
	"io.weight":              {def: "default 100\n", write: true},
	"io.stat":                {},
	"memory.max":             {def: "max\n", write: true},
	"memory.high":            {def: "max\n", write: true},
	"memory.low":             {def: "0\n", write: true},
	"memory.min":             {def: "0\n", write: true},
	"memory.swap.max":        {def: "max\n", write: true},
	"memory.swap.current":    {def: "0\n"},
	"memory.current":         {gen: func() string { return fmt.Sprintf("%d\n", memStats().anon) }},
	"memory.events":          {def: "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n"},
	"memory.stat":            {def: "anon 0\nfile 0\nkernel_stack 0\nslab 0\nsock 0\n"},
	"pids.max":               {live: (*cgStore).pidsMaxOf, put: (*cgStore).setPidsMax},
	"pids.current":           {live: (*cgStore).pidsCurrentOf},
	"pids.events":            {live: func(_ *cgStore, g *cgGroup, _ *dguest) string { return fmt.Sprintf("max %d\n", g.events) }},
	"cpuset.cpus":            {write: true},
	"cpuset.mems":            {write: true},
	"cpuset.cpus.effective":  {gen: func() string { return cpuList(hostCPUInfo().n) + "\n" }},
	"cpuset.mems.effective":  {def: "0\n"},
}

var cgFileNames = func() []string {
	names := make([]string, 0, len(cgFiles))
	for name := range cgFiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}()

func pidLines(ids []int) string {
	slices.Sort(ids)
	var b strings.Builder
	for _, id := range ids {
		fmt.Fprintf(&b, "%d\n", id)
	}
	return b.String()
}

// procsOf lists the live processes in g, as r's pid namespace numbers them.
func (s *cgStore) procsOf(g *cgGroup, r *dguest) string {
	var ids []int
	for _, ps := range s.fs.pt {
		if !ps.zombie && s.cgOf(ps) == g {
			if id := r.ps.ns.seen(ps); id != 0 {
				ids = append(ids, id)
			}
		}
	}
	return pidLines(ids)
}

// threadsOf lists the live threads of the processes in g.
func (s *cgStore) threadsOf(g *cgGroup, r *dguest) string {
	var ids []int
	for tid, p := range s.fs.procs {
		if p.ps != nil && !p.ps.zombie && s.cgOf(p.ps) == g && r.ps.ns.ancestorOf(p.ps.ns) {
			if id := r.ps.ns.localOf(tid); id != 0 {
				ids = append(ids, id)
			}
		}
	}
	return pidLines(ids)
}

// target is the live process a pid written to cgroup.procs or cgroup.threads
// names, in w's pid namespace (0 is w itself): a thread's names its process.
func (s *cgStore) target(w *dguest, v string) (*pstate, lxErrno) {
	id, err := strconv.Atoi(v)
	if err != nil || id < 0 {
		return nil, lxEINVAL
	}
	if id == 0 {
		return w.ps, 0
	}
	global := w.ps.ns.globalOf(id)
	var ps *pstate
	if p := s.fs.procs[global]; p != nil {
		ps = p.ps
	} else {
		ps = s.fs.pt[global]
	}
	if ps == nil || ps.zombie || !w.ps.ns.ancestorOf(ps.ns) {
		return nil, lxESRCH
	}
	return ps, 0
}

// moveProc moves the process a pid names into g, as writing cgroup.procs
// does; pids.max does not hold a move back, as Linux's does not. The writer
// must be able to write the cgroup.procs of the nearest cgroup above both the
// process's and g (EACCES), the containment of a delegated subtree, and both
// must be in its cgroup namespace (ENOENT). The writer is the file's opener,
// with the credentials and cgroup namespace it opened it with, as Linux
// checks them (since 5.16), not whoever it handed the descriptor to.
func (s *cgStore) moveProc(g *cgGroup, w *dguest, by *opener, v string) lxErrno {
	ps, e := s.target(w, v)
	if e != 0 {
		return e
	}
	src := s.cgOf(ps)
	com := g
	for !src.under(com) {
		com = com.parent
	}
	if by.dac {
		a := com.fileAttr("cgroup.procs", 0o644)
		if !dacPermits(&by.cred, a.uid, a.gid, a.mode, false, mayWrite) {
			return lxEACCES
		}
	}
	ns := by.cgns
	if ns == nil {
		ns = s.root
	}
	if !g.under(ns) || !src.under(ns) {
		return lxENOENT
	}
	ps.cg = g
	if g == s.root {
		ps.cg = nil
	}
	return 0
}

// moveThread is a write to cgroup.threads: in a domain cgroup a thread moves
// only with its process, so a thread already in g stays and any other is
// refused, as Linux refuses it.
func (s *cgStore) moveThread(g *cgGroup, w *dguest, _ *opener, v string) lxErrno {
	ps, e := s.target(w, v)
	if e != 0 {
		return e
	}
	if s.cgOf(ps) != g {
		return lxEOPNOTSUPP
	}
	return 0
}

func (s *cgStore) eventsOf(g *cgGroup, _ *dguest) string {
	populated := 0
	for _, ps := range s.fs.pt {
		if !ps.zombie && s.cgOf(ps).under(g) {
			populated = 1
			break
		}
	}
	return fmt.Sprintf("populated %d\nfrozen 0\n", populated)
}

func (s *cgStore) statOf(g *cgGroup, _ *dguest) string {
	n := 0
	for _, d := range s.dirs {
		if d != g && d.under(g) {
			n++
		}
	}
	return fmt.Sprintf("nr_descendants %d\nnr_dying_descendants 0\n", n)
}

func (s *cgStore) pidsMaxOf(g *cgGroup, _ *dguest) string {
	if g.pidsMax < 0 {
		return "max\n"
	}
	return fmt.Sprintf("%d\n", g.pidsMax)
}

func (s *cgStore) setPidsMax(g *cgGroup, _ *dguest, _ *opener, v string) lxErrno {
	if g.fixed {
		return lxEPERM
	}
	if v == "max" {
		g.pidsMax = -1
		return 0
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return lxEINVAL
	}
	g.pidsMax = n
	return 0
}

func (s *cgStore) pidsCurrentOf(g *cgGroup, _ *dguest) string {
	return fmt.Sprintf("%d\n", s.counts()[g])
}

// procCgroup is /proc/<pid>/cgroup of p as g reads it: p's cgroup's path from
// g's cgroup namespace's root.
func (g *dguest) procCgroup(p *dguest) []byte {
	s := g.dfs.cgStore()
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	return []byte("0::" + s.cgOf(p.ps).rel(s.cgNsOf(g.namespaces().cgns.group())) + "\n")
}

// cgNsID is the inode of cgroup namespace ns, for /proc/<pid>/ns/cgroup.
func cgNsID(ns *cgGroup) uint64 {
	if ns == nil {
		return 4026531835 // the initial cgroup namespace
	}
	return 4026540000 + 0x10000 + uint64(ns.id)
}

// cgroupMountRoot is the cgroup a cgroup2 mount by g shows as its root: its
// cgroup namespace's.
func (g *dguest) cgroupMountRoot() string {
	s := g.dfs.cgStore()
	g.dfs.mu.Lock()
	defer g.dfs.mu.Unlock()
	return s.cgNsOf(g.namespaces().cgns.group()).path
}
