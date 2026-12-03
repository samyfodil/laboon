//go:build darwin || linux

package hostfs

import (
	"path"
	"strings"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

// maxLocateDepth bounds the ".." chain Locate climbs.
const maxLocateDepth = 4096

// Locate is where n is now below f's root, whoever moved it. A directory is
// found by the names its descriptor's ".." chain is found under, up to the
// root, each the name in its parent that reaches the child's object; any other
// object by a name that reaches it in the directory laboon found it in, located
// the same way. false when n was removed or is no longer below the root.
func (f *HostDirFS) Locate(n core.Node) (string, bool) {
	hn, ok := n.(*HostNode)
	if !ok || hn.fs != f || hn.ref == nil {
		return "", false
	}
	if hn.kind != core.Dir {
		return f.locateLeaf(hn.ref.h)
	}
	return f.locateDir(hn.ref.h)
}

// Parent is the directory the directory n was last in as laboon reached and
// renamed it, kept once n is removed. false for the root and for a node
// reached by path.
func (f *HostDirFS) Parent(n core.Node) (core.Node, bool) {
	hn, ok := n.(*HostNode)
	if !ok || hn.fs != f || hn.ref == nil || hn.kind != core.Dir {
		return nil, false
	}
	l := hn.ref.h.link.Load()
	if l == nil {
		return nil, false
	}
	p, ok := l.parent.path()
	if !ok {
		if p = path.Dir(hn.p); p == "." {
			p = ""
		}
	}
	return f.handleNode(p, l.parent), true
}

func (f *HostDirFS) locateLeaf(h *hostHandle) (string, bool) {
	d, name, err := h.named()
	if err != nil {
		return "", false
	}
	defer d.unref()
	dp, ok := f.locateDir(d)
	if !ok {
		return "", false
	}
	if id, ok := f.hh.idAt(d, name); !ok || id != h.id {
		if name, ok = nameOf(f.hh, d, h.id); !ok {
			return "", false
		}
	}
	if dp == "" {
		return name, true
	}
	return dp + "/" + name, true
}

func (f *HostDirFS) locateDir(h *hostHandle) (string, bool) {
	r, ok := f.rootHandle()
	if !ok || h.acquire() != nil {
		return "", false
	}
	defer h.unref()
	if h.id == r.id {
		return "", true
	}
	var names []string
	child, dfd, own := h.id, h.fd, false
	defer func() {
		if own {
			unix.Close(dfd)
		}
	}()
	for child != r.id {
		if len(names) == maxLocateDepth {
			return "", false
		}
		p, err := unix.Openat(dfd, "..", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return "", false
		}
		if own {
			unix.Close(dfd)
		}
		dfd, own = p, true
		ph := &hostHandle{hh: f.hh, fd: p, kind: core.Dir, idx: -1}
		fi, err := f.hh.statH(ph)
		if err != nil || fileID(fi) == child {
			return "", false // the host root: n is not below f's root
		}
		name, ok := nameOf(f.hh, ph, child)
		if !ok {
			return "", false
		}
		names = append(names, name)
		child = fileID(fi)
	}
	for i, j := 0, len(names)-1; i < j; i, j = i+1, j-1 {
		names[i], names[j] = names[j], names[i]
	}
	return strings.Join(names, "/"), true
}

// nameOf is the name in dir that reaches the object id.
func nameOf(hh handleHost, dir *hostHandle, id core.NodeID) (string, bool) {
	list, err := hh.readDirH(dir)
	if err != nil {
		return "", false
	}
	// A listing's inode number can differ from the object's own (a stacked
	// host filesystem), so a name it matches is tried first, then each name.
	for _, byIno := range []bool{true, false} {
		for _, fi := range list {
			_, ino := HostDevIno(fi)
			if (ino == id.Ino) != byIno {
				continue
			}
			if got, ok := hh.idAt(dir, fi.Name()); ok && got == id {
				return fi.Name(), true
			}
		}
	}
	return "", false
}
