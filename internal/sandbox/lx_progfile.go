//go:build darwin || linux || windows

package sandbox

import (
	"os"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// progOpen is an open program file an exec loader reads: through its
// core.File, and mapped through the File's core.Mapper when it has one.
type progOpen struct {
	f      core.File
	loc    namespace.Loc // where it was opened from, when opened by path
	stable bool          // a host file no guest writes in place (openProg)
	own    bool          // the loader closes f
	hold   *dfile        // the description f belongs to, referenced while it is read
}

// release lets go of the program file.
func (p *progOpen) release() {
	if p.own && p.f != nil {
		p.f.Close()
	}
	if p.hold != nil {
		p.hold.unref()
	}
	*p = progOpen{}
}

// openProg opens the regular file at the resolved, symlink-free guest path gp
// for an exec loader through the Namespace (a symlink in the last place is
// refused, as a confined host open would). stable reports a host file no guest
// writes in place: in the root union's lower layer or a read-only filesystem,
// which a later run sees with the same identity.
func (g *dguest) openProg(gp string) (progOpen, lxErrno) {
	loc, err := g.vns().Resolve(gp, false)
	if err != nil {
		return progOpen{}, osErrno(err)
	}
	return g.openProgLoc(loc)
}

// openProgPath opens the program at gp, an absolute path in the Namespace,
// following symlinks.
func (g *dguest) openProgPath(gp string) (progOpen, lxErrno) {
	rp, e := g.resolve(gp, true)
	if e != 0 {
		return progOpen{}, e
	}
	return g.openProg(rp)
}

// openProgAt opens the program the guest path p names, relative to dirfd, from
// the node its walk finds, held until it is open: a rename or a swapped
// symlink after the walk does not change what runs.
func (g *dguest) openProgAt(dirfd int64, p string) (progOpen, lxErrno) {
	loc, e := g.walkLocAt(dirfd, p, true)
	if e != 0 {
		return progOpen{}, e
	}
	defer core.Hold(loc.Node)()
	walked(g, "interp", loc)
	return g.openProgLoc(loc)
}

// openProgLoc is openProg of the object a walk found at loc.
func (g *dguest) openProgLoc(loc namespace.Loc) (progOpen, lxErrno) {
	if loc.Node == nil {
		return progOpen{}, lxENOENT
	}
	switch loc.Node.Kind() {
	case core.Reg:
	case core.Dir:
		return progOpen{}, lxEACCES
	case core.Symlink:
		return progOpen{}, lxELOOP
	default:
		return progOpen{}, lxEACCES
	}
	f, err := loc.Node.Open(os.O_RDONLY)
	if err != nil {
		return progOpen{}, osErrno(err)
	}
	_, host := f.(core.Mapper)
	if !host {
		f = g.dfs.liveProg(f, loc.Node)
	}
	stable := host && core.IsReadOnly(loc.FS)
	if l, ok := loc.FS.(core.Layered); host && ok && g.dfs.upper != nil && loc.FS == g.dfs.overlay {
		lf, _ := l.Layer(loc.Node)
		stable = lf != g.dfs.upper
	}
	return progOpen{f: f, loc: loc, stable: stable, own: true}, 0
}

// descProg is the program file the open description d runs from (execveat
// AT_EMPTY_PATH, a /proc/<pid>/fd link): its regular file, held through d; a
// supervisor-owned file's own duplicate; or the object an O_PATH description
// holds, opened for reading.
func (g *dguest) descProg(d *dfile) (progOpen, lxErrno) {
	switch {
	case d.path.Node != nil:
		if d.path.Node.Kind() != core.Reg {
			return progOpen{}, lxEACCES
		}
		f, err := d.path.Node.Open(os.O_RDONLY)
		if err != nil {
			return progOpen{}, osErrno(err)
		}
		return progOpen{f: g.dfs.liveProg(f, d.path.Node), own: true}, 0
	case d.vf != nil:
		d.refs.Add(1)
		f := d.vf
		if d.vn != nil {
			f = g.dfs.liveProg(f, d.vn)
		}
		return progOpen{f: f, hold: d}, 0
	}
	return progOpen{}, lxEACCES
}

// liveProg is f, the open non-host file n, read as every other read of n is:
// through n's live shared backing while it has one, which holds the writes
// made since it was mapped. A host file is returned as it is.
func (fs *dfs) liveProg(f core.File, n core.Node) core.File {
	if _, host := f.(core.Mapper); host {
		return f
	}
	return liveFile{File: f, fs: fs, id: n.ID()}
}

type liveFile struct {
	core.File
	fs *dfs
	id core.NodeID
}

func (l liveFile) ReadAt(p []byte, off int64) (int, error) {
	for {
		sb := l.fs.backing(l.id)
		if sb == nil {
			return l.File.ReadAt(p, off)
		}
		if n, err := sb.ReadAt(p, off); err != errEvicted {
			return n, err
		}
	}
}

// Stat is the file's, sized as its live backing is while it has one.
func (l liveFile) Stat() (core.Info, error) {
	fi, err := l.File.Stat()
	sb := l.fs.backing(l.id)
	if err != nil || sb == nil {
		return fi, err
	}
	a := fi.Attr()
	a.Size = sb.size0()
	return core.FileInfo(fi.Name(), a, fi.ID()), nil
}
