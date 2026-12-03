//go:build darwin || linux

package hostfs

import (
	"os"
	"path/filepath"
	"testing"
)

// cacheSetup returns the cached host access over a lower and an upper layer.
func cacheSetup(t *testing.T) (*CachedFS, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir()) // the host walk refuses symlinks, as macOS's /var
	if err != nil {
		t.Fatal(err)
	}
	lower, upper := filepath.Join(dir, "lower"), filepath.Join(dir, "upper")
	for _, d := range []string{lower, upper} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return NewHostFS(lower, upper, "").(*CachedFS), upper
}

// TestCacheSeesMknodSocket checks a socket made with mknod in the upper layer
// ends the cache's memory of its path as missing.
func TestCacheSeesMknodSocket(t *testing.T) {
	c, upper := cacheSetup(t)
	p := filepath.Join(upper, "s")
	if _, err := c.hLstat(p); err == nil {
		t.Fatal("the socket exists before it is made")
	}
	if err := c.hMksock(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstat(p); err != nil {
		t.Fatalf("the socket is missing once made: %v", err)
	}
}

// TestCacheForgetsRenamedUpper checks a lookup's cached identity of an upper
// path is dropped when the name moves.
func TestCacheForgetsRenamedUpper(t *testing.T) {
	c, upper := cacheSetup(t)
	p, q := filepath.Join(upper, "a"), filepath.Join(upper, "b")
	if err := c.hMkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstatID(p); err != nil {
		t.Fatal(err)
	}
	if err := c.hRename(p, q, false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstatID(p); err == nil {
		t.Fatal("the old name is still found after the rename")
	}
	if _, err := c.hLstatID(q); err != nil {
		t.Fatalf("the new name is not found: %v", err)
	}
}

// TestCacheCreateForgetsOnlyItsName checks a create forgets that its own name
// was missing and nothing else: another name found missing stays so until a
// change through the cache makes it.
func TestCacheCreateForgetsOnlyItsName(t *testing.T) {
	c, upper := cacheSetup(t)
	c.exact = true // each object here has one spelling, so the exact mode holds on any host
	a, b := filepath.Join(upper, "a"), filepath.Join(upper, "b")
	for _, p := range []string{a, b} {
		if _, err := c.hLstat(p); err == nil {
			t.Fatalf("%s exists before it is made", p)
		}
	}
	if err := c.hMkdir(a, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(b, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstat(a); err != nil {
		t.Fatalf("the made name is missing: %v", err)
	}
	if _, err := c.hLstat(b); err == nil {
		t.Fatal("a create of one name forgot another's miss")
	}
	f, err := c.hOpen(a+"/f", os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := c.hLstat(a + "/f"); err != nil {
		t.Fatalf("a file made by an open is missing: %v", err)
	}
}

// TestCacheRenameReplacesFile checks a file renamed over another is what a
// lookup of the target finds, and its old name is gone.
func TestCacheRenameReplacesFile(t *testing.T) {
	c, upper := cacheSetup(t)
	a, b := filepath.Join(upper, "a"), filepath.Join(upper, "b")
	for _, p := range []string{a, b} {
		f, err := c.hOpen(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	fa, err := c.hLstatID(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstatID(b); err != nil {
		t.Fatal(err)
	}
	if err := c.hRename(a, b, false); err != nil {
		t.Fatal(err)
	}
	fb, err := c.hLstatID(b)
	if err != nil {
		t.Fatal(err)
	}
	da, ia := HostDevIno(fa)
	if db, ib := HostDevIno(fb); da != db || ia != ib {
		t.Error("the target still reads as the file it replaced")
	}
	if _, err := c.hLstatID(a); err == nil {
		t.Error("the old name is still found after the rename")
	}
	if err := c.hUnlink(b, false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstatID(b); err == nil {
		t.Error("an unlinked name is still found")
	}
}

// TestCacheRenameDirCarriesNames checks a directory renamed onto a name below
// which paths were missing makes them found.
func TestCacheRenameDirCarriesNames(t *testing.T) {
	c, upper := cacheSetup(t)
	from, to := filepath.Join(upper, "from"), filepath.Join(upper, "to")
	if _, err := c.hLstat(to + "/x"); err == nil {
		t.Fatal("to/x exists before it is made")
	}
	if err := c.hMkdir(from, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := c.hMkdir(from+"/x", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := c.hRename(from, to, false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstat(to + "/x"); err != nil {
		t.Fatalf("a name the rename carried is missing: %v", err)
	}
}

// TestCacheInexactForgetsAll checks that over a layer whose host reaches one
// object by several paths, a change through any path forgets every miss and
// every identity: the path a change names may not be the one a cached answer
// was filed under. A change beside the cache stands in for one through another
// spelling of the same name.
func TestCacheInexactForgetsAll(t *testing.T) {
	c, upper := cacheSetup(t)
	c.exact = false
	a, b, x := filepath.Join(upper, "a"), filepath.Join(upper, "b"), filepath.Join(upper, "x")
	if _, err := c.hLstat(b); err == nil {
		t.Fatal("b exists before it is made")
	}
	if err := os.Mkdir(x, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstatID(x); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(b, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := c.hMkdir(a, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstat(b); err != nil {
		t.Fatalf("a create kept another name's miss: %v", err)
	}
	if err := os.Remove(x); err != nil {
		t.Fatal(err)
	}
	if err := c.hUnlink(a, true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstatID(x); err == nil {
		t.Fatal("a removal kept another name's identity")
	}
}

// TestCacheAliasedName checks a create through one spelling of a directory's
// name ends a miss cached under another, on a host that reaches the directory
// by both (a case-insensitive darwin directory).
func TestCacheAliasedName(t *testing.T) {
	c, upper := cacheSetup(t)
	if err := os.Mkdir(filepath.Join(upper, "Probe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(upper, "probe")); err != nil {
		// A host that tells the names apart gets one folding case in the upper
		// layer, which newCachedFS would find inexact.
		c.HostFS, c.exact = foldFS{HostFS: c.HostFS, root: upper}, false
	}
	if err := c.hMkdir(filepath.Join(upper, "Dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	cached := filepath.Join(upper, "Dir", "f")
	if _, err := c.hLstat(cached); err == nil {
		t.Fatal("f exists before it is made")
	}
	f, err := c.hOpen(filepath.Join(upper, "dir", "f"), os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := c.hLstat(cached); err != nil {
		t.Fatalf("a create through another spelling kept the miss: %v", err)
	}
}

// TestCacheDirReplaced checks a directory moved away and made again is the
// new one for the calls that follow, not the open old one.
func TestCacheDirReplaced(t *testing.T) {
	c, upper := cacheSetup(t)
	a, b := filepath.Join(upper, "a"), filepath.Join(upper, "b")
	if err := c.hMkdir(a, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := c.hMkdir(filepath.Join(a, "old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := c.hRename(a, b, false); err != nil {
		t.Fatal(err)
	}
	if err := c.hMkdir(a, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstat(filepath.Join(a, "old")); err == nil {
		t.Fatal("a lookup in the new directory reached the moved one")
	}
	if err := c.hMkdir(filepath.Join(a, "new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(a, "new")); err != nil {
		t.Fatalf("a create in the new directory went elsewhere: %v", err)
	}
	if err := c.hUnlink(filepath.Join(a, "new"), true); err != nil {
		t.Fatal(err)
	}
	if err := c.hUnlink(a, true); err != nil {
		t.Fatalf("the new directory is not empty: %v", err)
	}
}

// TestCacheDirRemovedAndMade checks a directory removed and made again is the
// new one for the calls that follow, not the removed one.
func TestCacheDirRemovedAndMade(t *testing.T) {
	c, upper := cacheSetup(t)
	a := filepath.Join(upper, "a")
	if err := c.hMkdir(a, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := c.hMkdir(filepath.Join(a, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := c.hUnlink(filepath.Join(a, "x"), true); err != nil {
		t.Fatal(err)
	}
	if err := c.hUnlink(a, true); err != nil {
		t.Fatal(err)
	}
	if err := c.hMkdir(a, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := c.hMkdir(filepath.Join(a, "y"), 0o755); err != nil {
		t.Fatalf("a create in the new directory failed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(a, "y")); err != nil {
		t.Fatalf("a create in the new directory went elsewhere: %v", err)
	}
}

// TestCacheAddKeepsOtherMisses checks a create ends only its own path's miss
// where the upper layer names each object one way (else any miss may be
// another spelling of it, and all go), and the new path is found.
func TestCacheAddKeepsOtherMisses(t *testing.T) {
	c, upper := cacheSetup(t)
	p, q := filepath.Join(upper, "p"), filepath.Join(upper, "q")
	for _, x := range []string{p, q} {
		if _, err := c.hLstat(x); err == nil {
			t.Fatalf("%s exists before it is made", x)
		}
	}
	f, err := c.hOpen(p, os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := c.hLstat(p); err != nil {
		t.Fatalf("the file is missing once made: %v", err)
	}
	if c.absent[q] != c.exact {
		t.Fatalf("another path's miss kept: %v, names exact: %v", c.absent[q], c.exact)
	}
}

// TestCacheRenameDirSubtree checks a directory moved over a missing name
// makes its children found under the new name and gone under the old.
func TestCacheRenameDirSubtree(t *testing.T) {
	c, upper := cacheSetup(t)
	a, b := filepath.Join(upper, "a"), filepath.Join(upper, "b")
	if err := c.hMkdir(a, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := c.hMkdir(filepath.Join(a, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstat(filepath.Join(b, "x")); err == nil {
		t.Fatal("the child exists under the new name before the move")
	}
	if _, err := c.hLstatID(filepath.Join(a, "x")); err != nil {
		t.Fatal(err)
	}
	if err := c.hRename(a, b, false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstatID(filepath.Join(b, "x")); err != nil {
		t.Fatalf("the moved child is not found under the new name: %v", err)
	}
	if _, err := c.hLstatID(filepath.Join(a, "x")); err == nil {
		t.Fatal("the moved child is still found under the old name")
	}
}

// TestCacheFileMoveKeepsOthers checks a file's move and remove forget only
// their own names where the upper layer names each object one way, and a
// failed unlink nothing.
func TestCacheFileMoveKeepsOthers(t *testing.T) {
	c, upper := cacheSetup(t)
	f, g, z, k := filepath.Join(upper, "f"), filepath.Join(upper, "g"), filepath.Join(upper, "z"), filepath.Join(upper, "k")
	for _, p := range []string{f, k} {
		h, err := c.hOpen(p, os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		h.Close()
	}
	for _, p := range []string{g, z} {
		if _, err := c.hLstat(p); err == nil {
			t.Fatalf("%s exists", p)
		}
	}
	for _, p := range []string{f, k} {
		if _, err := c.hLstatID(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.hUnlink(filepath.Join(upper, "nope"), false); err == nil {
		t.Fatal("unlinked a missing file")
	}
	if err := c.hRename(f, g, false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstatID(g); err != nil {
		t.Fatalf("the moved file is not found under the new name: %v", err)
	}
	if _, err := c.hLstatID(f); err == nil {
		t.Fatal("the moved file is still found under the old name")
	}
	if err := c.hUnlink(g, false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.hLstatID(g); err == nil {
		t.Fatal("the removed file is still found")
	}
	if _, ok := c.ids[k]; c.absent[z] != c.exact || ok != c.exact {
		t.Fatalf("unrelated paths kept: miss %v, identity %v, names exact: %v", c.absent[z], ok, c.exact)
	}
}
