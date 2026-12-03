//go:build linux || darwin

package sandbox

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/overlayfs"
	"github.com/samyfodil/laboon/filesystems/quota"
	"github.com/samyfodil/laboon/internal/namespace"
)

const deepRel = "d1/d2/d3/d4/d5/d6/d7/d8/leaf"

// mountNS is a guest view as a run builds one: the overlay root of a host
// image, with fs mounted at /m.
func mountNS(tb testing.TB, fs core.FileSystem) *namespace.Namespace {
	tb.Helper()
	lower, upper := tb.TempDir(), tb.TempDir()
	if err := os.Mkdir(filepath.Join(lower, "m"), 0o755); err != nil {
		tb.Fatal(err)
	}
	ns := namespace.NewNamespace(overlayfs.OverlayFS(
		hostfs.NewHostDirFS(lower, hostfs.NewHostFS(lower, upper, "")),
		hostfs.NewHostDirFS(upper, hostfs.NewHostFS(lower, upper, ""))))
	ns.MountShadow("/m", fs)
	return ns
}

func makeDeep(tb testing.TB, root string) {
	tb.Helper()
	p := filepath.Join(root, filepath.FromSlash(deepRel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		tb.Fatal(err)
	}
}

// guestStat is what newfstatat does in the Namespace: a following walk of
// the path, then an unfollowed resolve of its answer and the node's Stat.
func guestStat(ns *namespace.Namespace, p string) (core.Attr, error) {
	gp, err := namespace.Walk{FollowLast: true}.Path(ns, p)
	if err != nil {
		return core.Attr{}, err
	}
	loc, err := ns.Resolve(gp, false)
	if err != nil {
		return core.Attr{}, err
	}
	return loc.Node.Stat()
}

func benchStat(b *testing.B, ns *namespace.Namespace, p string) {
	if _, err := guestStat(ns, p); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := guestStat(ns, p); err != nil {
			b.Fatal(err)
		}
	}
}

func mustStat(t *testing.T, ns *namespace.Namespace, p string, kind core.Kind) {
	t.Helper()
	a, err := guestStat(ns, p)
	if err != nil {
		t.Fatalf("stat %s: %v", p, err)
	}
	if a.Kind != kind {
		t.Fatalf("stat %s: kind %v, want %v", p, a.Kind, kind)
	}
}

func mustMiss(t *testing.T, ns *namespace.Namespace, p string) {
	t.Helper()
	if _, err := guestStat(ns, p); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stat %s: %v, want not-exist", p, err)
	}
}

func mustLoc(t *testing.T, ns *namespace.Namespace, p string) namespace.Loc {
	t.Helper()
	loc, err := ns.Resolve(p, false)
	if err != nil {
		t.Fatalf("resolve %s: %v", p, err)
	}
	return loc
}

// A walk through a host bind sees, on its next lookup, every change made to
// the host directory beside the guest and every change made through the
// mount; a symlink anywhere in it is resolved in the guest's namespace, never
// by the host.
func TestBindWalkSeesEveryChange(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	makeDeep(t, dir)
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("HOST"), 0o644); err != nil {
		t.Fatal(err)
	}
	ns := mountNS(t, hostfs.Dir(dir))
	leaf := "/m/" + deepRel
	host := filepath.Join(dir, filepath.FromSlash(deepRel))
	mustStat(t, ns, leaf, core.Reg)

	if err := os.Remove(host); err != nil {
		t.Fatal(err)
	}
	mustMiss(t, ns, leaf)
	if err := os.Mkdir(host, 0o755); err != nil {
		t.Fatal(err)
	}
	mustStat(t, ns, leaf, core.Dir)
	if err := os.Remove(host); err != nil {
		t.Fatal(err)
	}

	d8 := mustLoc(t, ns, path.Dir(leaf))
	if _, err := d8.FS.Create(d8.Node, "leaf", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	mustStat(t, ns, leaf, core.Reg)
	if err := d8.FS.Remove(d8.Node, "leaf", false); err != nil {
		t.Fatal(err)
	}
	mustMiss(t, ns, leaf)
	if gp, err := (namespace.Walk{}).Path(ns, leaf); err != nil || gp != leaf {
		t.Fatalf("a create's walk to the missing leaf: %q, %v", gp, err)
	}
	if _, err := (namespace.Walk{}).Path(ns, "/m/d1/nodir/leaf"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a create's walk below a missing directory: %v", err)
	}

	// d2 swapped for a host symlink out of the tree: the guest resolves its
	// absolute target from its own root, where nothing is.
	d2 := filepath.Join(dir, "d1", "d2")
	if err := os.Rename(d2, filepath.Join(dir, "d1", "real")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, d2); err != nil {
		t.Fatal(err)
	}
	mustMiss(t, ns, "/m/d1/d2/secret")
	if err := os.Remove(d2); err != nil {
		t.Fatal(err)
	}
	// A relative one is followed within the bind, by the namespace.
	if err := os.Symlink("real", d2); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(host, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	mustStat(t, ns, leaf, core.Reg)
	if gp, err := (namespace.Walk{FollowLast: true}).Path(ns, leaf); err != nil || gp != "/m/d1/real/"+deepRel[len("d1/d2/"):] {
		t.Fatalf("walk through the link: %q, %v", gp, err)
	}
	if err := os.Symlink("leaf", host+".link"); err != nil {
		t.Fatal(err)
	}
	if loc := mustLoc(t, ns, leaf+".link"); loc.Node.Kind() != core.Symlink {
		t.Fatalf("an unfollowed final link resolved to a %v", loc.Node.Kind())
	}
	mustStat(t, ns, leaf+".link", core.Reg)
}

// A mount below a bind shadows the bind's own directory there, also for a walk
// the bind could otherwise look up in one step.
func TestBindWalkEntersNestedMount(t *testing.T) {
	dir := t.TempDir()
	makeDeep(t, dir)
	inner, err := (&dfs{tmpDir: t.TempDir()}).tmpLayer()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inner.RootDir(), "only"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	ns := mountNS(t, hostfs.Dir(dir))
	ns.MountShadow("/m/d1/d2", inner)
	mustStat(t, ns, "/m/d1/d2/only", core.Reg)
	mustMiss(t, ns, "/m/"+deepRel)
}

// A walk through a tmpfs, mounted or the root of a rootless run, is kept in
// the resolve cache, and every change made through the tmpfs is seen on the
// next lookup.
func TestTmpfsWalkCached(t *testing.T) {
	for _, mounted := range []bool{true, false} {
		tl, err := (&dfs{tmpDir: t.TempDir()}).tmpLayer()
		if err != nil {
			t.Fatal(err)
		}
		makeDeep(t, tl.RootDir())
		ns, at := namespace.NewNamespace(tl), "/"
		if mounted {
			q, err := quota.NewOwned(tl, quota.Options{})
			if err != nil {
				t.Fatal(err)
			}
			ns, at = mountNS(t, tmpfsFS{q}), "/m/"
		}
		leaf := at + deepRel
		mustStat(t, ns, leaf, core.Reg)

		// Removed beside the tmpfs, which nothing but the guest changes, the
		// leaf is still the cached answer.
		host := filepath.Join(tl.RootDir(), filepath.FromSlash(deepRel))
		if err := os.Remove(host); err != nil {
			t.Fatal(err)
		}
		mustLoc(t, ns, leaf)
		tl.Touch()
		mustMiss(t, ns, leaf)
		if err := os.WriteFile(host, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		tl.Touch()
		dotdot := at + "d1/d2/../d2/d3"
		mustStat(t, ns, dotdot, core.Dir)

		d8 := mustLoc(t, ns, path.Dir(leaf))
		if err := d8.FS.Remove(d8.Node, "leaf", false); err != nil {
			t.Fatal(err)
		}
		mustMiss(t, ns, leaf)
		if _, err := d8.FS.Create(d8.Node, "leaf", core.CreateSpec{Kind: core.Dir, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
		mustStat(t, ns, leaf, core.Dir)

		d1 := mustLoc(t, ns, at+"d1")
		top := mustLoc(t, ns, strings.TrimSuffix(at, "/"))
		mustMiss(t, ns, at+"e1/d2")
		if err := top.FS.Rename(top.Node, "d1", top.Node, "e1"); err != nil {
			t.Fatal(err)
		}
		mustMiss(t, ns, leaf)
		mustMiss(t, ns, dotdot)
		mustStat(t, ns, at+"e1/"+deepRel[len("d1/"):], core.Dir)
		if _, err := d1.FS.Create(top.Node, "d1", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
		mustStat(t, ns, at+"d1", core.Reg)
		if _, err := guestStat(ns, leaf); !errors.Is(err, core.ErrNotDir) {
			t.Fatalf("stat below a file: %v", err)
		}
	}
}

// BenchmarkStatBindDeep stats a file 8 directories deep inside a host bind.
func BenchmarkStatBindDeep(b *testing.B) {
	dir := b.TempDir()
	makeDeep(b, dir)
	benchStat(b, mountNS(b, hostfs.Dir(dir)), "/m/"+deepRel)
}

// BenchmarkStatTmpfsDeep stats a file 8 directories deep inside a tmpfs mount.
func BenchmarkStatTmpfsDeep(b *testing.B) {
	t, err := (&dfs{tmpDir: b.TempDir()}).tmpLayer()
	if err != nil {
		b.Fatal(err)
	}
	makeDeep(b, t.RootDir())
	benchStat(b, mountNS(b, t), "/m/"+deepRel)
}

// BenchmarkStatNoRootDeep stats a file 8 directories deep in a rootless run's
// root, which is a tmpfs too.
func BenchmarkStatNoRootDeep(b *testing.B) {
	t, err := (&dfs{tmpDir: b.TempDir()}).tmpLayer()
	if err != nil {
		b.Fatal(err)
	}
	makeDeep(b, t.RootDir())
	benchStat(b, namespace.NewNamespace(t), "/"+deepRel)
}
