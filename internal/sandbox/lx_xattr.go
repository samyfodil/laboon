//go:build darwin || linux || windows

package sandbox

import (
	"strings"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// Extended attributes, as on a filesystem that keeps none but a file's
// capabilities (security.capability, lx_fcaps.go; darwin keeps real ones,
// xattr_darwin.go): a file lists no other names, and an attribute call passes
// Linux's checks and then finds no handler. Tools that copy attributes (cp -a,
// Python's shutil) take both in their stride.

const (
	lxSetxattr     = 5
	lxLsetxattr    = 6
	lxFsetxattr    = 7
	lxGetxattr     = 8
	lxLgetxattr    = 9
	lxFgetxattr    = 10
	lxListxattr    = 11
	lxLlistxattr   = 12
	lxFlistxattr   = 13
	lxRemovexattr  = 14
	lxLremovexattr = 15
	lxFremovexattr = 16

	lxXattrCreate  = 1
	lxXattrReplace = 2
	xattrNameMax   = 255
	xattrSizeMax   = 65536
)

// Xattr operations, in the syscall numbers' order.
const (
	xattrSet = iota
	xattrGet
	xattrList
	xattrRemove
)

// xattrName reads and checks the attribute name of a set, get or remove.
func (g *dguest) xattrName(addr uint64) (string, lxErrno) {
	n, err := g.readCStr(addr)
	if err != nil {
		return "", lxEFAULT
	}
	if n == "" || len(n) > xattrNameMax {
		return "", lxERANGE
	}
	return n, 0
}

// noXattrCall serves the twelve xattr syscalls on a filesystem that keeps no
// attributes: kind 0 follows symlinks, 1 does not (l*), 2 takes a fd (f*).
func (g *dguest) noXattrCall(op, kind uint64, a [6]uint64) int64 {
	if op == xattrSet && a[4]&^(lxXattrCreate|lxXattrReplace) != 0 {
		return sErr(lxEINVAL)
	}
	if r, ok := g.capXattrCall(op, kind, a); ok {
		return r
	}
	var x xattrInode
	var ro bool
	var loc namespace.Loc
	var d *dfile
	if kind == 2 {
		dd, ok := g.ft.get(int(int32(a[0])))
		if !ok || dd.fx.opath {
			return sErr(lxEBADF)
		}
		d = dd
		x, ro = g.fdXattrInode(d), g.descRO(d)
	} else {
		l, e := g.lookupLoc(lxAtFdcwd, a[0], kind == 0)
		if e != 0 {
			return sErr(e)
		}
		loc = l
		ro = core.IsReadOnly(loc.FS)
		fi, e := g.lstatFound(loc)
		if e != 0 {
			return sErr(e)
		}
		x.mode = lxModeOf(fi)
	}
	if op == xattrList {
		if d == nil || !nameless(d) {
			return g.xattrValue(g.capName(loc, d), a[1], int64(a[2]))
		}
		return g.noXattr(x, op, "", a[1], int64(a[2]))
	}
	name, e := g.xattrName(a[1])
	if e != 0 {
		return sErr(e)
	}
	if ro && (op == xattrRemove || op == xattrSet && uint64(a[3]) <= xattrSizeMax) {
		return sErr(lxEROFS) // mnt_want_write follows copying the call's arguments in, precedes the inode's checks
	}
	return g.noXattr(x, op, name, a[2], int64(a[3]))
}

// xattrInode is what Linux's checks of an xattr call need of an inode that
// keeps no attributes of its own: its type bits, whether it is anon_inodefs's
// (private, and owned by the initial namespace's root, so the guest's
// permission check fails), and a socket's protocol name, sockfs's one
// attribute (system.sockprotoname).
type xattrInode struct {
	mode  uint32
	anon  bool
	proto string
}

func (g *dguest) fdXattrInode(d *dfile) xattrInode {
	st, _ := d.ops.stat(g, d)
	x := xattrInode{mode: st.mode}
	if _, ok := d.ops.(interface{ anonInode() }); ok {
		x.anon = true
	}
	if s, ok := d.ops.(interface{ protoName(*dfile) string }); ok {
		x.proto = s.protoName(d)
	}
	return x
}

// noXattr is an xattr call on inode x, which keeps none: Linux's
// xattr_permission (user.* only on regular files and directories, trusted.*
// only with CAP_SYS_ADMIN in the initial namespace, which the guest never
// has), the capability module's rule for changing security.*, then the
// inode's handlers.
func (g *dguest) noXattr(x xattrInode, op uint64, name string, buf uint64, size int64) int64 {
	if op == xattrList {
		if x.proto == "" {
			return 0
		}
		return g.xattrValue("system.sockprotoname\x00", buf, size)
	}
	if op == xattrSet && uint64(size) > xattrSizeMax {
		return sErr(lxE2BIG)
	}
	write := op != xattrGet
	fsObj := x.mode&lxSIFMT == lxSIFREG || x.mode&lxSIFMT == lxSIFDIR
	switch {
	case strings.HasPrefix(name, "security."), strings.HasPrefix(name, "system."):
	case strings.HasPrefix(name, "trusted."), strings.HasPrefix(name, "user.") && !fsObj:
		if write {
			return sErr(lxEPERM)
		}
		return sErr(lxENODATA)
	case x.anon:
		return sErr(lxEACCES)
	}
	if write && !x.anon && strings.HasPrefix(name, "security.") && name != "security.capability" {
		return sErr(lxEPERM)
	}
	if op == xattrGet && x.proto != "" && name == "system.sockprotoname" {
		return g.xattrValue(x.proto+"\x00", buf, size)
	}
	return sErr(lxEOPNOTSUPP)
}

// xattrValue returns v as getxattr and listxattr do: its size for a zero
// size, ERANGE when it does not fit.
func (g *dguest) xattrValue(v string, buf uint64, size int64) int64 {
	if size == 0 {
		return int64(len(v))
	}
	if int64(len(v)) > size {
		return sErr(lxERANGE)
	}
	if err := g.writeMem(buf, []byte(v)); err != nil {
		return sErr(lxEFAULT)
	}
	return int64(len(v))
}

// sockProtoName is the name of a socket's protocol, as its sockfs dentry
// carries it.
func sockProtoName(family, typ, proto int) string {
	v6 := ""
	switch family {
	case lxAFUnix:
		if typ == lxSockStream {
			return "UNIX-STREAM"
		}
		return "UNIX"
	case lxAFInet6:
		v6 = "v6"
	case lxAFInet:
	case lxAFNetlink:
		return "NETLINK"
	default:
		return ""
	}
	switch {
	case typ == lxSockStream:
		return "TCP" + v6
	case typ == lxSockRaw:
		return "RAW" + v6
	case proto == 1 || proto == 58:
		return "PING" + v6
	}
	return "UDP" + v6
}
