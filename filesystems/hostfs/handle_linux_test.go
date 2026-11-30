package hostfs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/samyfodil/laboon/core"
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
	if a.Kind != core.Dir || a.Nlink != 0 {
		t.Fatalf("removed dir stat: kind %v nlink %d", a.Kind, a.Nlink)
	}
}

// TestFileNodeOpensLookedUpObject checks that a regular file's node opens,
// links and changes the file its lookup found after another is renamed onto
// its name.
func TestFileNodeOpensLookedUpObject(t *testing.T) {
	root, f := handleTree(t)
	mustWrite(t, filepath.Join(root, "f"), "first")
	n, err := f.Lookup(f.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, "g"), "second")
	if err := os.Rename(filepath.Join(root, "g"), filepath.Join(root, "f")); err != nil {
		t.Fatal(err)
	}
	h, err := n.Open(os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(h.(io.Reader))
	h.Close()
	if err != nil || string(b) != "first" {
		t.Fatalf("open read %q, %v", b, err)
	}
	// The looked-up file lost its last name to the rename, and Linux refuses a
	// new name for an unlinked file.
	if _, err := f.Link(f.Root(), "kept", n); err == nil || exists(filepath.Join(root, "kept")) {
		t.Fatalf("link of the unlinked file: %v", err)
	}
	mode := uint32(0o600)
	if err := n.SetAttr(core.AttrUpdate{Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(root, "f")); fi.Mode().Perm() == 0o600 {
		t.Fatal("chmod reached the file renamed onto the name")
	}
}

// TestHandlesStayWithinBudget checks that looking up and opening many files
// leaves the pinned descriptors bounded by the budget and the process's open
// descriptors where they were.
func TestHandlesStayWithinBudget(t *testing.T) {
	root, f := handleTree(t)
	for i := range 64 {
		mustWrite(t, filepath.Join(root, "f"+strconv.Itoa(i)), "x")
	}
	fds := func() int {
		ents, err := os.ReadDir("/proc/self/fd")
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
			h, err := nd.Open(os.O_RDONLY)
			if err != nil {
				t.Fatal(err)
			}
			h.Close()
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

// TestHeldNodeOutlivesEviction checks that a held node keeps its object
// through the eviction of every unheld handle.
func TestHeldNodeOutlivesEviction(t *testing.T) {
	root, f := handleTree(t)
	n := swapDir(t, root, f)
	release := core.Hold(n)
	defer release()
	mustWrite(t, filepath.Join(root, "x"), "x")
	for range handleBudget() * 3 {
		if _, err := f.Lookup(f.Root(), "x"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.Lookup(n, "old"); err != nil {
		t.Fatalf("held node lost its object: %v", err)
	}
	if _, err := f.Lookup(n, "new"); err == nil {
		t.Fatal("held node reached the swapped-in dir")
	}
}

// TestRemoveUnpinsObject checks that removing a name closes the idle handles
// of the object it named, so a removed file's storage is freed as on Linux
// once nothing uses it.
func TestRemoveUnpinsObject(t *testing.T) {
	root, f := handleTree(t)
	mustWrite(t, filepath.Join(root, "gone"), "x")
	mustWrite(t, filepath.Join(root, "over"), "y")
	mustWrite(t, filepath.Join(root, "src"), "z")
	for _, name := range []string{"gone", "over"} {
		if _, err := f.Lookup(f.Root(), name); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Remove(f.Root(), "gone", false); err != nil {
		t.Fatal(err)
	}
	if err := f.Rename(f.Root(), "src", f.Root(), "over"); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		l, _ := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if l == filepath.Join(root, "gone")+" (deleted)" || l == filepath.Join(root, "over")+" (deleted)" {
			t.Fatalf("a descriptor still pins the removed %s", l)
		}
	}
}
