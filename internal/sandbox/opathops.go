package sandbox

import (
	"errors"
	"io"

	"github.com/samyfodil/laboon/core"
)

// opathOps is an O_PATH description: it names an object and does no I/O on
// it, so every file operation fails EBADF, as Linux's empty file operations of
// an FMODE_PATH file do. fstat and fstatfs report the object it holds.
type opathOps struct{}

func (opathOps) read(*dguest, *dfile, [][2]uint64, int64) int64       { return sErr(lxEBADF) }
func (opathOps) write(*dguest, *dfile, [][2]uint64) int64             { return sErr(lxEBADF) }
func (opathOps) pread(*dguest, *dfile, [][2]uint64, int64) int64      { return sErr(lxEBADF) }
func (opathOps) pwrite(*dguest, *dfile, [][2]uint64, int64) int64     { return sErr(lxEBADF) }
func (opathOps) seek(*dguest, *dfile, int64, int64) int64             { return sErr(lxEBADF) }
func (opathOps) getdents(*dguest, *dfile, uint64, int64) int64        { return sErr(lxEBADF) }
func (opathOps) ioctl(*dguest, *dfile, uint64, uint64) int64          { return sErr(lxEBADF) }
func (opathOps) setattr(*dguest, *dfile, core.AttrUpdate) lxErrno     { return lxEBADF }
func (opathOps) truncate(*dguest, *dfile, int64) int64                { return sErr(lxEBADF) }
func (opathOps) fallocate(*dguest, *dfile, int64, int64, int64) int64 { return sErr(lxEBADF) }
func (opathOps) fsync(*dguest, *dfile, bool) int64                    { return sErr(lxEBADF) }
func (opathOps) setFlags(*dguest, *dfile, int64)                      {}
func (opathOps) release(d *dfile)                                     { d.releaseAll() }
func (opathOps) xattrs(*dguest, *dfile) (core.XattrFile, bool)        { return nil, false }

func (opathOps) mapObject(*dfile, bool, func(int, io.ReaderAt) error) (bool, error) {
	return false, nil
}

func (opathOps) reopen(g *dguest, d *dfile, flags int64) (*dfile, lxErrno) {
	return g.reopenPath(d, flags)
}

func (opathOps) poll(*dguest, *dfile, *waiter) (uint16, pollKind) {
	return pollDefaultMask, pollFixed
}

func (opathOps) stat(g *dguest, d *dfile) (lxStat, lxErrno) {
	if d.path.Node == nil {
		return g.statGuest(d.name())
	}
	return g.statLoc(d.path)
}

func (opathOps) statfs(g *dguest, d *dfile) (core.StatFS, error) {
	if sf, ok := d.path.FS.(core.StatFSer); ok && d.path.Node != nil {
		st, err := sf.StatFS(d.path.Node)
		if !errors.Is(err, errors.ErrUnsupported) {
			return st, err
		}
	}
	return g.statfsPath(d.name())
}

// reaches reports whether the name gp still reaches the object n.
func (g *dguest) reaches(gp string, n core.Node) bool {
	loc, err := g.vns().Resolve(gp, false)
	return err == nil && loc.Node.ID() == n.ID()
}
