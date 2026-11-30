//go:build darwin || linux

package hostfs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/bind"
)

func handleTree(t *testing.T) (string, core.FileSystem) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return root, Dir(root)
}

func mustWrite(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// swapDir looks dir "a" up, then moves it to "b" and puts a new "a" with a
// different file in its place, as another writer racing the lookup would.
func swapDir(t *testing.T, root string, f core.FileSystem) core.Node {
	t.Helper()
	if err := os.Mkdir(filepath.Join(root, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, "a", "old"), "old")
	n, err := f.Lookup(f.Root(), "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "a"), filepath.Join(root, "b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, "a", "new"), "new")
	return n
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// TestNodeActsOnLookedUpObject checks that every operation through a node
// reaches the object its lookup found, not one swapped onto its name since.
func TestNodeActsOnLookedUpObject(t *testing.T) {
	root, f := handleTree(t)
	n := swapDir(t, root, f)

	if _, err := f.Lookup(n, "old"); err != nil {
		t.Fatalf("lookup in the looked-up dir: %v", err)
	}
	if _, err := f.Lookup(n, "new"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("lookup reached the swapped-in dir: %v", err)
	}
	if _, err := f.Create(n, "made", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Create(n, "sub", core.CreateSpec{Kind: core.Dir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(root, "b", "made")) || !exists(filepath.Join(root, "b", "sub")) || exists(filepath.Join(root, "a", "made")) {
		t.Fatal("create did not land in the looked-up dir")
	}
	if err := f.Rename(n, "made", n, "renamed"); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(root, "b", "renamed")) {
		t.Fatal("rename did not act in the looked-up dir")
	}
	if err := f.Remove(n, "old", false); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(root, "b", "old")) {
		t.Fatal("unlink did not act in the looked-up dir")
	}
	mode, mt := uint32(0o700), int64(1_000_000_000)
	if err := n.SetAttr(core.AttrUpdate{Mode: &mode, Mtime: &mt}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.Stat(filepath.Join(root, "b"))
	a, _ := os.Stat(filepath.Join(root, "a"))
	if b.Mode().Perm() != 0o700 || a.Mode().Perm() == 0o700 {
		t.Fatalf("chmod: b %v a %v", b.Mode(), a.Mode())
	}
	if b.ModTime().Unix() != 1 || a.ModTime().Unix() == 1 {
		t.Fatalf("utimes: b %v a %v", b.ModTime(), a.ModTime())
	}
	ents, err := f.ReadDir(n)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name == "new" {
			t.Fatal("readdir listed the swapped-in dir")
		}
	}
}

// TestNodeOfRemovedDirFails checks that a node whose directory was removed and
// replaced by a symlink acts on nothing: the removed directory takes no new
// names, and the symlink is never followed.
func TestNodeOfRemovedDirFails(t *testing.T) {
	root, f := handleTree(t)
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	n, err := f.Lookup(f.Root(), "d")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "d")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "d")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Create(n, "x", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err == nil {
		t.Fatal("create in a removed dir succeeded")
	}
	if _, err := f.Create(n, "y", core.CreateSpec{Kind: core.Dir, Mode: 0o755}); err == nil {
		t.Fatal("mkdir in a removed dir succeeded")
	}
	if exists(filepath.Join(outside, "x")) || exists(filepath.Join(outside, "y")) {
		t.Fatal("an operation followed the swapped-in symlink")
	}
	a, err := n.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind != core.Dir || runtime.GOOS == "linux" && a.Nlink != 0 {
		t.Fatalf("removed dir stat: kind %v nlink %d", a.Kind, a.Nlink)
	}
}

// TestHandlesStayWithinBudget checks that looking up, holding and opening
// many files leaves the pinned descriptors bounded by the budget and the
// process's open descriptors where they were.
func TestHandlesStayWithinBudget(t *testing.T) {
	root, f := handleTree(t)
	for i := range 64 {
		mustWrite(t, filepath.Join(root, "f"+strconv.Itoa(i)), "x")
	}
	fds := func() int {
		ents, err := os.ReadDir(map[string]string{"linux": "/proc/self/fd", "darwin": "/dev/fd"}[runtime.GOOS])
		if err != nil {
			t.Fatal(err)
		}
		return len(ents)
	}
	r := f.Root()
	spin := func(n int) {
		for i := range n {
			nd, err := f.Lookup(r, "f"+strconv.Itoa(i%64))
			if err != nil {
				t.Fatal(err)
			}
			release := core.Hold(nd)
			h, err := nd.Open(os.O_RDONLY)
			if err != nil {
				t.Fatal(err)
			}
			h.Close()
			release()
		}
	}
	spin(handleBudget() * 2)
	before := fds()
	spin(100_000)
	if got := handles.open(); got > handleBudget()+handleBudget()/4+1 {
		t.Fatalf("%d handles pinned, budget %d", got, handleBudget())
	}
	if after := fds(); after > before+handleBudget()/4+1 {
		t.Fatalf("descriptors grew from %d to %d", before, after)
	}
}

// TestUnnamedHandleLeavesTree checks that a looked-up name no node names
// any more, and whose descriptor is closed or was never kept (a darwin
// non-directory), leaves its directory's handle tree.
func TestUnnamedHandleLeavesTree(t *testing.T) {
	root, f := handleTree(t)
	mustWrite(t, filepath.Join(root, "f"), "x")
	n, err := f.Lookup(f.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	h := n.(*HostNode).ref.h
	d := h.link.Load().parent
	evictAll(t)
	h.nodes.Store(0)
	prune(h)
	d.kmu.RLock()
	_, kept := d.kids["f"]
	d.kmu.RUnlock()
	if kept {
		t.Fatalf("an unnamed idle handle stays in the tree (refs %d)", h.refs.Load())
	}
	runtime.KeepAlive(n)
}

// evictAll closes the descriptor of every handle nothing references, as the
// budget's sweep does under pressure.
func evictAll(t *testing.T) {
	t.Helper()
	handles.mu.Lock()
	saved := handles.max
	handles.max = 0
	for n := -1; n != len(handles.all); {
		n = len(handles.all)
		handles.evict()
	}
	handles.max = saved
	handles.mu.Unlock()
}

// TestHeldNodeOutlivesEviction checks that a held node keeps its object
// through the eviction of every unheld handle.
func TestHeldNodeOutlivesEviction(t *testing.T) {
	root, f := handleTree(t)
	n := swapDir(t, root, f)
	release := core.Hold(n)
	defer release()
	evictAll(t)
	if _, err := f.Lookup(n, "old"); err != nil {
		t.Fatalf("held node lost its object: %v", err)
	}
	if _, err := f.Lookup(n, "new"); err == nil {
		t.Fatal("held node reached the swapped-in dir")
	}
}

// TestEvictedNodeNeverReachesSwappedObject checks that a node whose pin was
// dropped while nothing held it fails rather than acting on another object
// that took its name since.
func TestEvictedNodeNeverReachesSwappedObject(t *testing.T) {
	root, f := handleTree(t)
	n := swapDir(t, root, f)
	evictAll(t)
	if _, err := f.Lookup(n, "new"); err == nil {
		t.Fatal("evicted node reached the swapped-in dir")
	}
	if err := n.SetAttr(core.AttrUpdate{Mode: new(uint32(0o700))}); err == nil {
		t.Fatal("chmod through an evicted node reached the swapped-in dir")
	}
	if fi, err := os.Stat(filepath.Join(root, "a")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("swapped-in dir changed: %v %v", fi.Mode(), err)
	}
}

// TestFileSwapNeverActsOnImpostor checks that a file node whose name another
// file took between the lookup and the operation never reads, changes or
// links that other file.
func TestFileSwapNeverActsOnImpostor(t *testing.T) {
	root, f := handleTree(t)
	mustWrite(t, filepath.Join(root, "f"), "first")
	n, err := f.Lookup(f.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, "g"), "impostor")
	if err := os.Rename(filepath.Join(root, "g"), filepath.Join(root, "f")); err != nil {
		t.Fatal(err)
	}
	if h, err := n.Open(os.O_RDONLY); err == nil {
		b, err := io.ReadAll(h.(io.Reader))
		h.Close()
		if err != nil || string(b) != "first" {
			t.Fatalf("open reached the impostor: %q, %v", b, err)
		}
	}
	if a, err := n.Stat(); err == nil && a.Size != int64(len("first")) {
		t.Fatalf("stat reached the impostor: size %d", a.Size)
	}
	mode := uint32(0o600)
	if err := n.SetAttr(core.AttrUpdate{Mode: &mode}); err == nil && runtime.GOOS == "darwin" {
		t.Fatal("chmod of a file with no name left succeeded")
	}
	if fi, err := os.Lstat(filepath.Join(root, "f")); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("chmod reached the impostor: %v %v", fi.Mode(), err)
	}
	if _, err := f.Link(f.Root(), "l", n); err == nil {
		b, err := os.ReadFile(filepath.Join(root, "l"))
		if err != nil || string(b) != "first" {
			t.Fatalf("link named the impostor: %q, %v", b, err)
		}
	}
}

// TestTruncatingOpenSparesImpostor checks that an O_TRUNC open of a file node
// whose name another file took leaves that other file whole, and truncates
// only the node's own file if it opens at all.
func TestTruncatingOpenSparesImpostor(t *testing.T) {
	root, f := handleTree(t)
	mustWrite(t, filepath.Join(root, "f"), "first")
	n, err := f.Lookup(f.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "f"), filepath.Join(root, "keep")); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, "g"), "impostor")
	if err := os.Rename(filepath.Join(root, "g"), filepath.Join(root, "f")); err != nil {
		t.Fatal(err)
	}
	h, err := n.Open(os.O_WRONLY | os.O_TRUNC)
	if err == nil {
		h.Close()
		if b, err := os.ReadFile(filepath.Join(root, "keep")); err != nil || len(b) != 0 {
			t.Fatalf("own file after O_TRUNC open: %q, %v", b, err)
		}
	}
	if b, err := os.ReadFile(filepath.Join(root, "f")); err != nil || string(b) != "impostor" {
		t.Fatalf("O_TRUNC open truncated the impostor: %q, %v", b, err)
	}
}

// TestBindHoldsItsRoot checks that a bind keeps the directory it was bound
// from through a rename outside laboon and the eviction of every unheld
// handle, as a mount pins its root.
func TestBindHoldsItsRoot(t *testing.T) {
	root, f := handleTree(t)
	n := swapDir(t, root, f)
	b := bind.Bind(f, n)
	evictAll(t)
	if _, err := b.Lookup(b.Root(), "old"); err != nil {
		t.Fatalf("the bind lost its root: %v", err)
	}
	if _, err := b.Lookup(b.Root(), "new"); err == nil {
		t.Fatal("the bind reached the directory that took its root's name")
	}
	runtime.KeepAlive(b)
}

// TestOwnedDirGenFollowsRename checks that a change made through a directory
// node kept across a rename of its parent is filed under the directory's new
// path, so a resolver's cached walks of that path are dropped.
func TestOwnedDirGenFollowsRename(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := newOwnedDir(root, true)
	a, err := d.Create(d.Root(), "a", core.CreateSpec{Kind: core.Dir, Mode: 0o755})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := d.Create(a, "sub", core.CreateSpec{Kind: core.Dir, Mode: 0o755})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Rename(d.Root(), "a", d.Root(), "b"); err != nil {
		t.Fatal(err)
	}
	before := d.DirGen("b/sub")
	if _, err := d.Create(sub, "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if d.DirGen("b/sub") == before {
		t.Fatal("a create in b/sub left its version as it was")
	}
	if !exists(filepath.Join(root, "b", "sub", "f")) {
		t.Fatal("create did not land in the renamed directory")
	}
}

// TestTruncatingOpen checks that an O_TRUNC open through a file node
// truncates its file, read-only access included, as Linux does.
func TestTruncatingOpen(t *testing.T) {
	root, f := handleTree(t)
	for _, acc := range []int{os.O_WRONLY, os.O_RDWR, os.O_RDONLY} {
		mustWrite(t, filepath.Join(root, "f"), "content")
		n, err := f.Lookup(f.Root(), "f")
		if err != nil {
			t.Fatal(err)
		}
		h, err := n.Open(acc | os.O_TRUNC)
		if err != nil {
			t.Fatal(err)
		}
		h.Close()
		if b, err := os.ReadFile(filepath.Join(root, "f")); err != nil || len(b) != 0 {
			t.Fatalf("access %d: file after O_TRUNC open: %q, %v", acc, b, err)
		}
	}
}
