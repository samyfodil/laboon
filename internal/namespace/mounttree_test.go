package namespace

import (
	"testing"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// tree is a memfs holding the directories and files paths name ("x/" for a
// directory).
func tree(t *testing.T, paths ...string) FileSystem {
	t.Helper()
	m := memfs.NewMemFS()
	for _, p := range paths {
		cur := m.Root()
		names := splitPath(p)
		for i, name := range names {
			kind := Dir
			if i == len(names)-1 && p[len(p)-1] != '/' {
				kind = Reg
			}
			next, err := m.Lookup(cur, name)
			if err != nil {
				if next, err = m.Create(cur, name, CreateSpec{Kind: kind, Mode: 0o755}); err != nil {
					t.Fatal(err)
				}
			}
			cur = next
		}
	}
	return m
}

func exists(ns *Namespace, w Walk, p string) bool {
	loc, err := w.Loc(ns, p)
	return err == nil && loc.Node != nil
}

// A root moved onto / is stacked on the old root: a walk from the old root
// enters it only through "..", one from inside it crosses its own mounts and
// does not climb out, and an absolute symlink met there restarts at the old
// root.
func TestMountTreeMovedRoot(t *testing.T) {
	old := tree(t, "oldmarker", "sub/", "nr/")
	ns := NewNamespace(old)
	moved := tree(t, "newmarker", "sub/", "etc/")
	n := ns.Attach(nil, Loc{Path: "/"}, moved, 0)
	ns.Attach(n, Loc{Path: "/sub"}, tree(t, "inner"), 0)
	if _, err := moved.Create(moved.Root(), "abs", CreateSpec{Kind: Symlink, Mode: 0o777, Target: "/oldmarker"}); err != nil {
		t.Fatal(err)
	}
	plain := Walk{FollowLast: true}
	for p, want := range map[string]bool{
		"/oldmarker": true, "/newmarker": false, "/sub/inner": false, "/./oldmarker": true,
		"/../newmarker": true, "/../sub/inner": true, "/nr/../newmarker": true, "/../oldmarker": false,
	} {
		if got := exists(ns, plain, p); got != want {
			t.Errorf("from the old root %s: %v, want %v", p, got, want)
		}
	}
	cwd := Walk{FollowLast: true, Start: Loc{FS: moved, Node: moved.Root(), Path: "/", Mnt: n}}
	for p, want := range map[string]bool{
		"newmarker": true, "sub/inner": true, "../newmarker": true, "../oldmarker": false, "abs": true, "etc/../sub/inner": true,
	} {
		if got := exists(ns, cwd, p); got != want {
			t.Errorf("from the moved root %s: %v, want %v", p, got, want)
		}
	}
	ns.SetTop(n)
	for p, want := range map[string]bool{"/newmarker": true, "/sub/inner": true, "/../oldmarker": false, "/abs": false} {
		if got := exists(ns, plain, p); got != want {
			t.Errorf("with the moved root on top %s: %v, want %v", p, got, want)
		}
	}
}

// A directory held in a covered mount walks in that mount and its own mounts;
// ".." from its root climbs above the mount point, where the name enters the
// covering mount, and ".." up to its root enters the mount stacked there.
func TestMountTreeCovered(t *testing.T) {
	ns := NewNamespace(tree(t, "mc/"))
	afs := tree(t, "amark", "d/", "sub/")
	a := ns.Attach(nil, Loc{Path: "/mc"}, afs, 0)
	ns.Attach(a, Loc{Path: "/mc/sub"}, tree(t, "inner"), 0)
	ns.MountShadow("/mc", tree(t, "cmark"))
	top := Walk{FollowLast: true, Start: Loc{FS: afs, Node: afs.Root(), Path: "/mc", Mnt: a}}
	d, err := afs.Lookup(afs.Root(), "d")
	if err != nil {
		t.Fatal(err)
	}
	dir := Walk{FollowLast: true, Start: Loc{FS: afs, Node: d, Path: "/mc/d", Mnt: a}}
	for _, c := range []struct {
		w    Walk
		p    string
		want bool
	}{
		{Walk{FollowLast: true}, "/mc/cmark", true},
		{Walk{FollowLast: true}, "/mc/amark", false},
		{top, "amark", true},
		{top, "sub/inner", true},
		{top, "../mc/cmark", true},
		{top, "../mc/amark", false},
		{dir, "../cmark", true},
		{dir, "../amark", false},
		{dir, "../../mc/cmark", true},
	} {
		if got := exists(ns, c.w, c.p); got != c.want {
			t.Errorf("%s from %s: %v, want %v", c.p, c.w.Start.Path, got, c.want)
		}
	}
	if !ns.Unmount("/mc") || !exists(ns, Walk{}, "/mc/amark") || !exists(ns, dir, "../amark") {
		t.Error("umount does not uncover the covered mount")
	}
}
