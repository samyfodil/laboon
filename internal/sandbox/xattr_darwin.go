//go:build darwin

package sandbox

import (
	"errors"
	"strings"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
	"golang.org/x/sys/unix"
)

// Extended attributes: real host xattrs, set on the upper layer (copying the
// file up first) and read through the overlay. Only Linux-namespaced names are
// exposed, so the host's own com.apple.* attributes stay invisible. There are
// no POSIX ACLs: system.* reads as absent and cannot be set.

func init() {
	for nr := uint64(5); nr <= 16; nr++ {
		op, kind := (nr-5)/3, (nr-5)%3 // set/get/list/remove x path/lpath/fd
		syscalls[nr] = func(g *dguest, a [6]uint64) int64 { return g.xattr(op, kind, a) }
	}
}

func lxXattrNamespace(name string) bool {
	for _, p := range []string{"user.", "trusted.", "security.", "system."} {
		if strings.HasPrefix(name, p) && len(name) > len(p) {
			return true
		}
	}
	return false
}

func darwinXattrErr(err error) lxErrno {
	if errors.Is(err, unix.ENOATTR) {
		return lxENODATA
	}
	return osErrno(err)
}

// xattr serves the twelve xattr syscalls: op 0 set, 1 get, 2 list, 3 remove;
// kind 0 follows symlinks, 1 does not (l*), 2 takes a fd (f*).
func (g *dguest) xattr(op, kind uint64, a [6]uint64) int64 {
	if op == xattrSet && a[4]&^(lxXattrCreate|lxXattrReplace) != 0 {
		return sErr(lxEINVAL)
	}
	if r, ok := g.capXattrCall(op, kind, a); ok {
		return r
	}
	var at namespace.Loc
	var d *dfile
	if kind == 2 {
		dd, ok := g.ft.get(int(a[0]))
		if !ok || dd.fx.opath {
			return sErr(lxEBADF)
		}
		if _, ok := g.xattrFile(dd); !ok {
			x := g.fdXattrInode(dd)
			if op == xattrList && !nameless(dd) {
				return g.xattrValue(g.capName(namespace.Loc{}, dd), a[1], int64(a[2]))
			}
			if op == xattrList {
				return g.noXattr(x, op, "", a[1], int64(a[2]))
			}
			name, e := g.xattrName(a[1])
			if e != 0 {
				return sErr(e)
			}
			return g.noXattr(x, op, name, a[2], int64(a[3]))
		}
		at, d = g.heldLoc(dd.ownLoc()), dd
	} else {
		loc, e := g.lookupLoc(lxAtFdcwd, a[0], kind == 0)
		if e != 0 {
			return sErr(e)
		}
		at = loc
		if loc.Node != nil {
			if _, ok := loc.Node.(core.XattrNode); !ok {
				fi, e := g.lstatLoc(loc)
				if e != 0 {
					return sErr(e)
				}
				x := xattrInode{mode: lxModeOf(fi)}
				if op == xattrList {
					return g.xattrValue(g.capName(loc, nil), a[1], int64(a[2]))
				}
				name, e := g.xattrName(a[1])
				if e != 0 {
					return sErr(e)
				}
				return g.noXattr(x, op, name, a[2], int64(a[3]))
			}
		}
	}
	var name string
	if op != 2 {
		n, err := g.readCStr(a[1])
		if err != nil {
			return sErr(lxEFAULT)
		}
		if n == "" || len(n) > xattrNameMax {
			return sErr(lxERANGE)
		}
		if !lxXattrNamespace(n) {
			return sErr(lxEOPNOTSUPP)
		}
		name = n
	}
	switch op {
	case 0:
		return g.setxattr(at, d, name, a[2], int64(a[3]), int64(a[4]))
	case 1:
		return g.getxattr(at, d, name, a[2], int64(a[3]))
	case 2:
		return g.listxattr(at, d, a[1], int64(a[2]))
	default:
		return g.removexattr(at, d, name)
	}
}

// xattrFile is what an fd-level xattr call on d acts on: its open file's
// handle, or the node of a directory or a special; false for an object of no
// filesystem (a pipe, a socket, stub-served stdio).
func (g *dguest) xattrFile(d *dfile) (core.XattrFile, bool) {
	if d.ops == nil {
		return nil, false
	}
	return d.ops.xattrs(g, d)
}

// inPlaceXattr is xattrFile when a change belongs on the open object itself
// (fdInPlace).
func (g *dguest) inPlaceXattr(d *dfile) (core.XattrFile, bool) {
	if !g.fdInPlace(d) || d.vf == nil && d.sn != nil {
		return nil, false
	}
	return g.xattrFile(d)
}

func (g *dguest) getxattr(at namespace.Loc, d *dfile, name string, buf uint64, size int64) int64 {
	if strings.HasPrefix(name, "system.") {
		return sErr(lxENODATA)
	}
	var val []byte
	var err error
	if d != nil {
		st, se := d.ops.stat(g, d)
		if se != 0 {
			return sErr(se)
		}
		if st.mode&lxSIFMT == lxSIFLNK && strings.HasPrefix(name, "user.") {
			return sErr(lxENODATA)
		}
		x, ok := g.xattrFile(d)
		if !ok {
			return sErr(lxEOPNOTSUPP)
		}
		val, err = x.Getxattr(name)
	} else {
		loc, e := g.nodeAt(at, d)
		if e != 0 {
			return sErr(e)
		}
		if loc.Node.Kind() == core.Symlink && strings.HasPrefix(name, "user.") {
			return sErr(lxENODATA)
		}
		xn, ok := loc.Node.(core.XattrNode)
		if !ok {
			return sErr(lxEOPNOTSUPP) // a synthetic node carries no xattrs
		}
		val, err = xn.Getxattr(name)
	}
	if err != nil {
		return sErr(darwinXattrErr(err))
	}
	if size == 0 {
		return int64(len(val))
	}
	if int64(len(val)) > size {
		return sErr(lxERANGE)
	}
	if err := g.writeMem(buf, val); err != nil {
		return sErr(lxEFAULT)
	}
	return int64(len(val))
}

func (g *dguest) listxattr(at namespace.Loc, d *dfile, buf uint64, size int64) int64 {
	var raw []byte
	var err error
	if d != nil {
		x, ok := g.xattrFile(d)
		if !ok {
			return 0
		}
		raw, err = x.Listxattr()
	} else {
		loc, e := g.nodeAt(at, d)
		if e != 0 {
			return sErr(e)
		}
		xn, ok := loc.Node.(core.XattrNode)
		if !ok {
			return 0 // a synthetic node lists no xattrs
		}
		raw, err = xn.Listxattr()
	}
	if err != nil {
		return sErr(darwinXattrErr(err))
	}
	var out []byte
	for _, nm := range strings.Split(string(raw), "\x00") {
		if lxXattrNamespace(nm) && nm != xattrCaps {
			out = append(append(out, nm...), 0)
		}
	}
	out = append(out, g.capName(at, d)...)
	if size == 0 {
		return int64(len(out))
	}
	if int64(len(out)) > size {
		return sErr(lxERANGE)
	}
	if err := g.writeMem(buf, out); err != nil {
		return sErr(lxEFAULT)
	}
	return int64(len(out))
}

func (g *dguest) setxattr(at namespace.Loc, d *dfile, name string, valAddr uint64, size, flags int64) int64 {
	if flags&^(lxXattrCreate|lxXattrReplace) != 0 {
		return sErr(lxEINVAL)
	}
	if size < 0 || size > xattrSizeMax {
		return sErr(lxE2BIG)
	}
	if strings.HasPrefix(name, "system.") {
		return sErr(lxEOPNOTSUPP)
	}
	val, err := g.readMem(valAddr, int(size))
	if err != nil {
		return sErr(lxEFAULT)
	}
	df := 0
	if flags&lxXattrCreate != 0 {
		df |= unix.XATTR_CREATE
	}
	if flags&lxXattrReplace != 0 {
		df |= unix.XATTR_REPLACE
	}
	user := strings.HasPrefix(name, "user.")
	if x, ok := g.inPlaceXattr(d); ok {
		if g.descRO(d) {
			return sErr(lxEROFS)
		}
		st, se := d.ops.stat(g, d)
		if se != 0 {
			return sErr(se)
		}
		if t := st.mode & lxSIFMT; user && t != lxSIFREG && t != lxSIFDIR {
			return sErr(lxEPERM)
		}
		err = x.Setxattr(name, val, df)
	} else {
		loc, e := g.nodeAt(at, d)
		if e != 0 {
			return sErr(e)
		}
		if core.IsReadOnly(loc.FS) {
			return sErr(lxEROFS)
		}
		if k := loc.Node.Kind(); user && k != core.Reg && k != core.Dir {
			return sErr(lxEPERM)
		}
		xn, ok := loc.Node.(core.XattrNode)
		if !ok {
			return sErr(lxEOPNOTSUPP)
		}
		err = xn.Setxattr(name, val, df)
	}
	if err != nil {
		return sErr(darwinXattrErr(err))
	}
	g.notify(at.Path, inAttrib, 0)
	return 0
}

func (g *dguest) removexattr(at namespace.Loc, d *dfile, name string) int64 {
	if strings.HasPrefix(name, "system.") {
		return sErr(lxENODATA)
	}
	var err error
	if x, ok := g.inPlaceXattr(d); ok {
		if g.descRO(d) {
			return sErr(lxEROFS)
		}
		err = x.Removexattr(name)
	} else {
		loc, e := g.nodeAt(at, d)
		if e != 0 {
			return sErr(e)
		}
		if core.IsReadOnly(loc.FS) {
			return sErr(lxEROFS)
		}
		xn, ok := loc.Node.(core.XattrNode)
		if !ok {
			return sErr(lxEOPNOTSUPP)
		}
		err = xn.Removexattr(name)
	}
	if err != nil {
		return sErr(darwinXattrErr(err))
	}
	g.notify(at.Path, inAttrib, 0)
	return 0
}
