package hostfs

import (
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/samyfodil/laboon/core"
)

// A symlink the host made in a tree it shares with the guest (Dir) holds its
// target as the host wrote it, and host code follows it from wherever it is.
// Moved closer to the root, a relative one can climb out of the tree. Before
// the guest moves one there, or a directory holding any, unmoor folds each
// such link as the guest's own links are (inertlink.go): the guest reads the
// same target, while on the host it leads nowhere. A move that keeps or
// deepens the depth cannot carry a link further out than it reached.

// liveLinker reports whether the symlink at host path p is one the host made
// that host code follows by a relative target, and its target as the guest
// reads it.
type liveLinker interface {
	liveLink(p string) (string, bool, error)
}

type liveLinkerH interface {
	liveLinkH(h *hostHandle) (string, bool, error)
}

// unlistedLinker names the host symlinks in directory p that its listing
// leaves out (Windows lists no reparse point).
type unlistedLinker interface {
	unlistedLinks(p string) ([]string, error)
}

var foldSeq atomic.Uint64

// depth is how many directories below the root path p names.
func depth(p string) int {
	if p == "" || p == "." {
		return 0
	}
	return strings.Count(p, "/") + 1
}

func (f *HostDirFS) dirAt(n *HostNode) string {
	if at, ok := n.at(); ok {
		return at
	}
	return n.p
}

// unmoor folds the host's relative symlinks that name in from reaches, the
// entry itself or, for a directory, everything below it, when a move into to
// would take them closer to the root.
func (f *HostDirFS) unmoor(from *HostNode, name string, to *HostNode) error {
	if !f.keepLinks || depth(f.dirAt(to)) >= depth(f.dirAt(from)) {
		return nil
	}
	n, err := f.Lookup(from, name)
	if err != nil {
		return nil
	}
	return f.foldBelow(from, name, n.(*HostNode))
}

func (f *HostDirFS) foldBelow(dir *HostNode, name string, n *HostNode) error {
	switch n.Kind() {
	case core.Symlink:
		return f.foldLink(dir, name, n)
	case core.Dir:
		ents, err := f.ReadDir(n)
		if err != nil {
			return err
		}
		for _, e := range ents {
			if e.Kind != core.Symlink && e.Kind != core.Dir {
				continue
			}
			c, err := f.Lookup(n, e.Name)
			if err != nil {
				continue
			}
			if err := f.foldBelow(n, e.Name, c.(*HostNode)); err != nil {
				return err
			}
		}
		if u, ok := f.h.(unlistedLinker); ok {
			hp, _ := f.cpath(dir, name)
			names, err := u.unlistedLinks(hp)
			if err != nil {
				return err
			}
			for _, c := range names {
				if err := f.foldLink(n, c, nil); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// liveTarget is the guest target of the symlink name in dir (n, where it has
// a node), and whether the host made it and follows it by a relative target.
func (f *HostDirFS) liveTarget(dir *HostNode, name string, n *HostNode) (string, bool, error) {
	if n != nil && n.ref != nil {
		if l, ok := f.hh.(liveLinkerH); ok {
			h, err := n.handle()
			if err != nil {
				return "", false, err
			}
			defer h.unref()
			return l.liveLinkH(h)
		}
	}
	if l, ok := f.h.(liveLinker); ok {
		hp, _ := f.cpath(dir, name)
		return l.liveLink(hp)
	}
	return "", false, nil
}

// foldLink replaces the host's symlink name in dir with one that holds the
// same guest target as the guest's own links do: made under a hidden name,
// then renamed over it, so the name never stops reaching that target.
func (f *HostDirFS) foldLink(dir *HostNode, name string, n *HostNode) error {
	t, live, err := f.liveTarget(dir, name, n)
	if err != nil || !live {
		return err
	}
	tmp := core.TmpfilePrefix + "link-" + strconv.FormatUint(foldSeq.Add(1), 36)
	at := f.Root().(*HostNode)
	if _, err := f.Create(at, tmp, core.CreateSpec{Kind: core.Symlink, Target: t, Mode: 0o777}); err != nil {
		return err
	}
	err = f.move(at, tmp, dir, name, false)
	if err != nil {
		f.remove(at, tmp, false)
	}
	if !errors.Is(err, syscall.EXDEV) {
		return err
	}
	// The link's directory is on another host filesystem than the root: the
	// fold is made beside it, its name in sight for as long as that takes.
	if _, err := f.Create(dir, tmp, core.CreateSpec{Kind: core.Symlink, Target: t, Mode: 0o777}); err != nil {
		return err
	}
	if err = f.move(dir, tmp, dir, name, false); err != nil {
		f.remove(dir, tmp, false)
	}
	return err
}

// unmoorLink folds the host's symlink target before a hard link to it is made
// in dir closer to the root, so both names are one folded link, and is the
// node to link: the folded one where it folded target.
func (f *HostDirFS) unmoorLink(target, dir *HostNode) (*HostNode, error) {
	if !f.keepLinks || target.Kind() != core.Symlink {
		return target, nil
	}
	tp := f.dirAt(target)
	if depth(f.dirAt(dir))+1 >= depth(tp) {
		return target, nil
	}
	i := strings.LastIndexByte(tp, '/')
	parent, err := f.LookupPath(f.Root(), tp[:max(i, 0)])
	if err != nil {
		return target, nil
	}
	pn, name := parent.(*HostNode), tp[i+1:]
	if err := f.foldLink(pn, name, target); err != nil {
		return nil, err
	}
	n, err := f.Lookup(pn, name)
	if err != nil {
		return nil, err
	}
	if n.ID() != target.ID() && n.Kind() != core.Symlink {
		return nil, core.NotExist("link", tp)
	}
	return n.(*HostNode), nil
}
