//go:build darwin || linux || windows

package sandbox

import (
	"os"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// progOpen is an open program file an exec loader reads: through its
// core.File, and mapped through the File's core.Mapper when it has one.
type progOpen struct {
	f      core.File
	node   core.Node // the vfs node it was opened from, when opened by path
	stable bool      // a host file no guest writes in place (openProg)
	own    bool      // the loader closes f
	hold   *dfile    // the description f belongs to, referenced while it is read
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
	stable := host && core.IsReadOnly(loc.FS)
	if l, ok := loc.FS.(core.Layered); host && ok && g.dfs.upper != nil && loc.FS == g.dfs.overlay {
		lf, _ := l.Layer(loc.Node)
		stable = lf != g.dfs.upper
	}
	return progOpen{f: f, node: loc.Node, stable: stable, own: true}, 0
}

// descProg is the program file the open description d runs from (execveat
// AT_EMPTY_PATH, a /proc/<pid>/fd link): its regular file, held through d; a
// supervisor-owned file's own duplicate; or an O_PATH pin reopened for reading.
func (g *dguest) descProg(d *dfile) (progOpen, lxErrno) {
	switch {
	case d.pathFD != nil:
		pin := d.pathFD
		if up := d.pinUp.Load(); up != nil {
			pin = up
		}
		f, e := reopenReadable(pin)
		if e != 0 {
			return progOpen{}, e
		}
		return progOpen{f: hostfs.Adopt(f), own: true}, 0
	case d.vf != nil:
		d.refs.Add(1)
		return progOpen{f: d.vf, node: d.vn, hold: d}, 0
	case d.f != nil:
		f, e := dupFile(d.f)
		if e != 0 {
			return progOpen{}, e
		}
		return progOpen{f: hostfs.Adopt(f), own: true}, 0
	}
	return progOpen{}, lxEACCES
}
