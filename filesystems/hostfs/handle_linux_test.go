package hostfs

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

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

// TestHandlesWithoutProc checks that a node opens, changes and links its file
// with no /proc mounted, as under a nested laboon or a minimal host, and that
// a name another file took is refused rather than acted on.
func TestHandlesWithoutProc(t *testing.T) {
	saved := procFd
	procFd = filepath.Join(t.TempDir(), "noproc") + "/"
	defer func() { procFd = saved }()
	noFchmodat2.Store(true)
	defer noFchmodat2.Store(false)

	root, f := handleTree(t)
	mustWrite(t, filepath.Join(root, "f"), "data")
	n, err := f.Lookup(f.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	h, err := n.Open(os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(h.(io.Reader))
	h.Close()
	if err != nil || string(b) != "data" {
		t.Fatalf("read %q, %v", b, err)
	}
	mode := uint32(0o600)
	if err := n.SetAttr(core.AttrUpdate{Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	if fi := statOf(t, filepath.Join(root, "f")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// With neither /proc nor CAP_DAC_READ_SEARCH the host links names, not
	// objects, so the link is refused rather than raced.
	if _, err := f.Link(f.Root(), "l", n); err == nil {
		if !os.SameFile(statOf(t, filepath.Join(root, "f")), statOf(t, filepath.Join(root, "l"))) {
			t.Fatal("link names another file")
		}
	} else if !errors.Is(err, unix.EPERM) {
		t.Fatal(err)
	}

	mustWrite(t, filepath.Join(root, "g"), "other")
	if err := os.Link(filepath.Join(root, "f"), filepath.Join(root, "keep")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "g"), filepath.Join(root, "f")); err != nil {
		t.Fatal(err)
	}
	if h, err := n.Open(os.O_RDONLY); err == nil {
		b, err := io.ReadAll(h.(io.Reader))
		h.Close()
		if err != nil || string(b) != "data" {
			t.Fatalf("open reached the file renamed onto the name: %q, %v", b, err)
		}
	}
	mode = 0o640
	if err := n.SetAttr(core.AttrUpdate{Mode: &mode}); err == nil && statOf(t, filepath.Join(root, "keep")).Mode().Perm() != 0o640 {
		t.Fatal("chmod reported success without changing the file")
	}
	if fi := statOf(t, filepath.Join(root, "f")); fi.Mode().Perm() == 0o640 {
		t.Fatal("chmod reached the file renamed onto the name")
	}
	if _, err := f.Link(f.Root(), "l2", n); err == nil && !os.SameFile(statOf(t, filepath.Join(root, "keep")), statOf(t, filepath.Join(root, "l2"))) {
		t.Fatal("link reached the file renamed onto the name")
	}
}

// TestRenamedNodeOpensWithoutProc checks that a file laboon renamed, and
// the directory it renamed above it, are reached by their new names: a node
// opens its file with no /proc to fall back on, after its handle was closed
// too.
func TestRenamedNodeOpensWithoutProc(t *testing.T) {
	saved := procFd
	procFd = filepath.Join(t.TempDir(), "noproc") + "/"
	defer func() { procFd = saved }()
	root, f := handleTree(t)
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, "a", "b", "f"), "data")
	a, err := f.Lookup(f.Root(), "a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.Lookup(a, "b")
	if err != nil {
		t.Fatal(err)
	}
	n, err := f.Lookup(b, "f")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Rename(b, "f", b, "g"); err != nil {
		t.Fatal(err)
	}
	if err := f.Rename(f.Root(), "a", f.Root(), "c"); err != nil {
		t.Fatal(err)
	}
	readAll := func() {
		t.Helper()
		h, err := n.Open(os.O_RDONLY)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(h.(io.Reader))
		h.Close()
		if err != nil || string(got) != "data" {
			t.Fatalf("read %q, %v", got, err)
		}
	}
	readAll()
	evictAll(t)
	readAll()
	if p, ok := n.(*HostNode).at(); !ok || p != "c/b/g" {
		t.Fatalf("node at %q %v", p, ok)
	}
}

// TestBlockingFifoOpenWaitsOnItsObject checks that a blocking open of a fifo
// node whose name another fifo took waits for, and opens, the node's own
// fifo.
func TestBlockingFifoOpenWaitsOnItsObject(t *testing.T) {
	root, f := handleTree(t)
	if err := unix.Mkfifo(filepath.Join(root, "p"), 0o644); err != nil {
		t.Fatal(err)
	}
	n, err := f.Lookup(f.Root(), "p")
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root, "q"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "q"), filepath.Join(root, "p")); err != nil {
		t.Fatal(err)
	}
	opened := make(chan core.File, 1)
	go func() {
		h, err := n.Open(os.O_RDONLY)
		if err != nil {
			t.Error(err)
		}
		opened <- h
	}()
	own, err := n.Open(os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	impostor, err := os.OpenFile(filepath.Join(root, "p"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer impostor.Close()
	h := <-opened
	if h == nil {
		return
	}
	defer h.Close()
	got, err := h.Stat()
	if err != nil {
		t.Fatal(err)
	}
	want, err := own.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if got.ID() != want.ID() {
		t.Fatal("the blocking open opened the fifo renamed onto the name")
	}
}

func statOf(t *testing.T, p string) os.FileInfo {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

// TestOpenPastFifoImpostor checks that a file node whose name a fifo took
// still opens its own file for writing rather than failing on the fifo.
func TestOpenPastFifoImpostor(t *testing.T) {
	root, f := handleTree(t)
	mustWrite(t, filepath.Join(root, "f"), "first")
	n, err := f.Lookup(f.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root, "p"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "p"), filepath.Join(root, "f")); err != nil {
		t.Fatal(err)
	}
	h, err := n.Open(os.O_WRONLY)
	if err != nil {
		t.Fatal(err)
	}
	h.Close()
}
