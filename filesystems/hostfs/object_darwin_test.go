package hostfs

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

func objectTree(t *testing.T) (string, *HostDirFS) {
	t.Helper()
	root, f := handleTree(t)
	return root, f.(*HostDirFS)
}

func lookupAll(t *testing.T, f *HostDirFS, names ...string) map[string]core.Node {
	t.Helper()
	out := map[string]core.Node{}
	for _, n := range names {
		nd, err := f.Lookup(f.Root(), n)
		if err != nil {
			t.Fatal(err)
		}
		if nd.(*HostNode).ref == nil {
			t.Fatalf("%s: path-bound node, want a handle", n)
		}
		out[n] = nd
	}
	return out
}

// TestActsOnObject: a regular file, a symlink and a directory are acted on
// through a descriptor of the object itself; a fifo, which an open would
// count a reader of, and a socket, which cannot be opened, by their checked
// names.
func TestActsOnObject(t *testing.T) {
	root, f := objectTree(t)
	at := func(n string) string { return filepath.Join(root, n) }
	mustWrite(t, at("r"), "x")
	if err := os.Symlink("tgt", at("l")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(at("d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(at("p"), 0o644); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", at("s"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for name, m := range map[string]os.FileMode{"w": 0o200, "x": 0o100, "n": 0} {
		mustWrite(t, at(name), "x")
		if err := os.Chmod(at(name), m); err != nil {
			t.Fatal(err)
		}
	}
	nodes := lookupAll(t, f, "r", "l", "d", "p", "s", "w", "x", "n")

	for name, n := range nodes {
		a, err := n.Stat()
		if err != nil {
			t.Fatalf("%s: stat: %v", name, err)
		}
		if a.Kind != n.Kind() {
			t.Errorf("%s: stat reached a %v, want a %v", name, a.Kind, n.Kind())
		}
	}

	mode, mtime := uint32(0o600), int64(1_000_000_000)*12345
	for _, name := range []string{"r", "l"} {
		n := nodes[name]
		if err := n.SetAttr(core.AttrUpdate{Mode: &mode, Mtime: &mtime}); err != nil {
			t.Fatalf("%s: setattr: %v", name, err)
		}
		fi, err := os.Lstat(at(name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 || fi.ModTime().Unix() != 12345 {
			t.Errorf("%s: mode %v mtime %v", name, fi.Mode().Perm(), fi.ModTime().Unix())
		}
	}
	if s, err := nodes["l"].(*HostNode).Readlink(); err != nil || s != "tgt" {
		t.Errorf("readlink: %q %v", s, err)
	}
	for _, name := range []string{"r", "l", "d"} {
		x := nodes[name].(*HostNode)
		if err := x.Setxattr("user.k", []byte(name), 0); err != nil {
			t.Fatalf("%s: setxattr: %v", name, err)
		}
		if v, err := x.Getxattr("user.k"); err != nil || string(v) != name {
			t.Errorf("%s: getxattr: %q %v", name, v, err)
		}
		if err := x.Removexattr("user.k"); err != nil {
			t.Errorf("%s: removexattr: %v", name, err)
		}
	}

	// A file its owner may not read is reached with the access the host
	// grants: write, else execute, else, with none, by its checked name.
	if err := nodes["w"].(*HostNode).Setxattr("user.k", []byte("w"), 0); err != nil {
		t.Errorf("w: setxattr: %v", err)
	}
	readable := uint32(0o644)
	for _, name := range []string{"w", "x", "n"} {
		n := nodes[name]
		if err := n.SetAttr(core.AttrUpdate{Mtime: &mtime}); err != nil {
			t.Errorf("%s: utimes: %v", name, err)
		}
		if err := n.SetAttr(core.AttrUpdate{Mode: &readable}); err != nil {
			t.Errorf("%s: chmod: %v", name, err)
		}
		fi, err := os.Lstat(at(name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o644 || fi.ModTime().Unix() != 12345 {
			t.Errorf("%s: mode %v mtime %v", name, fi.Mode().Perm(), fi.ModTime().Unix())
		}
	}
	b := make([]byte, 8)
	if n, err := unix.Getxattr(at("w"), "user.k", b); err != nil || string(b[:n]) != "w" {
		t.Errorf("w: xattr %q %v", b[:max(n, 0)], err)
	}

	for _, name := range []string{"p", "s"} {
		n := nodes[name]
		if err := n.SetAttr(core.AttrUpdate{Mode: &mode, Mtime: &mtime}); err != nil {
			t.Errorf("%s: setattr by name: %v", name, err)
		}
		fi, err := os.Lstat(at(name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 || fi.ModTime().Unix() != 12345 {
			t.Errorf("%s: mode %v mtime %v", name, fi.Mode().Perm(), fi.ModTime().Unix())
		}
		if err := n.(*HostNode).Setxattr("user.k", []byte(name), 0); err != nil {
			t.Errorf("%s: setxattr by name: %v", name, err)
		}
		if v, err := n.(*HostNode).Getxattr("user.k"); err != nil || string(v) != name {
			t.Errorf("%s: getxattr by name: %q %v", name, v, err)
		}
	}
	err = f.ReachSocket(nodes["s"], func(addr string) error {
		c, err := net.Dial("unix", addr)
		if err == nil {
			c.Close()
		}
		return err
	})
	if err != nil {
		t.Errorf("connect by name: %v", err)
	}

	h, err := nodes["p"].Open(os.O_RDONLY | HostONonblock)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := h.Stat()
	h.Close()
	if err != nil || fi.ID() != nodes["p"].ID() {
		t.Errorf("fifo open reached %v %v, want %v", fi, err, nodes["p"].ID())
	}

	if _, err := f.Link(f.Root(), "r2", nodes["r"]); err != nil {
		t.Fatal(err)
	}
	if a, b := fileIDOf(t, at("r")), fileIDOf(t, at("r2")); a != b {
		t.Errorf("link reached %v, want %v", b, a)
	}
}

// TestNameSwap swaps another object in at the name between its check and the
// act: the act reaches the checked object or fails, never the one swapped in.
func TestNameSwap(t *testing.T) {
	root, f := objectTree(t)
	at := func(n string) string { return filepath.Join(root, n) }
	mustWrite(t, at("r"), "x")
	if err := os.Symlink("tgt", at("l")); err != nil {
		t.Fatal(err)
	}
	nodes := lookupAll(t, f, "r", "l")
	mustWrite(t, at("imp-r"), "yyyy")
	if err := os.Symlink("other", at("imp-l")); err != nil {
		t.Fatal(err)
	}

	var swapped []string
	swap := func(name string) {
		if name != "r" && name != "l" {
			return
		}
		for _, s := range swapped {
			if s == name {
				return
			}
		}
		swapped = append(swapped, name)
		if err := os.Rename(at(name), at(name+".moved")); err != nil {
			t.Error(err)
		}
		if err := os.Rename(at("imp-"+name), at(name)); err != nil {
			t.Error(err)
		}
	}
	unswap := func() {
		if len(swapped) == 0 {
			t.Error("no name check ran")
		}
		for _, name := range swapped {
			if err := os.Rename(at(name), at("imp-"+name)); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(at(name+".moved"), at(name)); err != nil {
				t.Fatal(err)
			}
		}
		swapped = nil
	}
	nameCheckedHook = swap
	t.Cleanup(func() { nameCheckedHook = nil })

	impMode := func(name string) os.FileMode {
		fi, err := os.Lstat(at("imp-" + name))
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm()
	}
	mode := uint32(0o600)
	for _, name := range []string{"r", "l"} {
		before := impMode(name)
		err := nodes[name].SetAttr(core.AttrUpdate{Mode: &mode})
		unswap()
		if err == nil {
			t.Errorf("%s: chmod across a swap succeeded", name)
		}
		if m := impMode(name); m != before {
			t.Errorf("%s: chmod reached the object swapped in: %v", name, m)
		}
	}

	if s, err := nodes["l"].(*HostNode).Readlink(); err == nil || s == "other" {
		t.Errorf("readlink across a swap: %q %v", s, err)
	}
	unswap()

	if err := nodes["r"].(*HostNode).Setxattr("user.k", []byte("v"), 0); err == nil {
		t.Error("setxattr across a swap succeeded")
	}
	unswap()
	b := make([]byte, 8)
	if _, err := unix.Getxattr(at("imp-r"), "user.k", b); err != unix.ENOATTR {
		t.Errorf("setxattr reached the object swapped in: %v", err)
	}

	a, err := nodes["r"].Stat()
	unswap()
	if err == nil && a.Size != 1 {
		t.Errorf("stat across a swap reached the object swapped in: size %d", a.Size)
	}

	if _, err := f.Link(f.Root(), "r2", nodes["r"]); err == nil {
		t.Error("link across a swap succeeded")
	}
	unswap()
	if _, err := os.Lstat(at("r2")); !os.IsNotExist(err) {
		t.Errorf("link across a swap left r2: %v", err)
	}
}

func fileIDOf(t *testing.T, p string) core.NodeID {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fileID(fi)
}

// readerSpy is a host layer that reports an open through it that leaves
// fifo with a reader: a writer's nonblocking open of a fifo succeeds only
// while it has one.
type readerSpy struct {
	HostFS
	t    *testing.T
	fifo string
}

func (s readerSpy) hOpen(p string, flag int, perm os.FileMode) (*os.File, error) {
	f, err := s.HostFS.hOpen(p, flag, perm)
	if w, werr := unix.Open(s.fifo, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); werr == nil {
		unix.Close(w)
		s.t.Errorf("open of %s (%#x) counted as the fifo's reader", p, flag)
	}
	return f, err
}

// TestPathBoundXattr: a confined layer whose nodes keep no handle reaches a
// regular file, a symlink and a directory through a descriptor checked to be
// the object, the symlink's being the link itself, and a fifo's attributes by
// its checked name, without an open that counts as its reader.
func TestPathBoundXattr(t *testing.T) {
	root, _ := handleTree(t)
	at := func(n string) string { return filepath.Join(root, n) }
	mustWrite(t, at("r"), "x")
	if err := os.Symlink("r", at("l")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(at("d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(at("p"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := NewHostDirFS(root, readerSpy{NewRawHostFS(root), t, at("p")})
	f.SetConfine(true)
	names := []string{"r", "l", "d", "p"}
	nodes := map[string]*HostNode{}
	for _, n := range names {
		nd, err := f.Lookup(f.Root(), n)
		if err != nil {
			t.Fatal(err)
		}
		if nodes[n] = nd.(*HostNode); nodes[n].ref != nil {
			t.Fatalf("%s: node keeps a handle, want path-bound", n)
		}
	}
	hostXattr := func(n string) string {
		b := make([]byte, 64)
		k, err := unix.Lgetxattr(at(n), "user.k", b)
		if err != nil {
			t.Fatalf("%s: host getxattr: %v", n, err)
		}
		return string(b[:k])
	}
	for _, n := range names {
		if err := nodes[n].Setxattr("user.k", []byte(n), 0); err != nil {
			t.Fatalf("%s: setxattr: %v", n, err)
		}
		if got, err := nodes[n].Getxattr("user.k"); err != nil || string(got) != n {
			t.Errorf("%s: getxattr: %q %v", n, got, err)
		}
		if got := hostXattr(n); got != n {
			t.Errorf("%s: host has %q, want %q", n, got, n)
		}
	}
}

// TestPinReleasedInUse: a regular file whose name went to another object is
// reached through its pin; the last hold released while an operation is
// using the pin leaves that operation on the object, never on a closed
// descriptor.
func TestPinReleasedInUse(t *testing.T) {
	root, f := objectTree(t)
	at := func(n string) string { return filepath.Join(root, n) }
	t.Cleanup(func() { pinTakenHook = nil })
	taken := 0

	// held is name's node, held, its name then given to another object; the
	// next operation to take its pin releases the hold.
	held := func(name string) *HostNode {
		t.Helper()
		mustWrite(t, at(name), "old")
		n := lookupAll(t, f, name)[name].(*HostNode)
		release := n.Hold()
		pinTakenHook = func() {
			release()
			taken++
		}
		mustWrite(t, at("new"), "new!")
		if err := os.Rename(at("new"), at(name)); err != nil {
			t.Fatal(err)
		}
		return n
	}

	a, err := held("s").Stat()
	if err != nil || a.Size != 3 {
		t.Errorf("stat: size %d, %v; want the held object's 3", a.Size, err)
	}

	mode := uint32(0o600)
	if err := held("c").SetAttr(core.AttrUpdate{Mode: &mode}); err != nil {
		t.Errorf("chmod: %v", err)
	}

	o, err := held("o").Open(os.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer o.Close()
	b := make([]byte, 8)
	if k, err := o.ReadAt(b, 0); string(b[:k]) != "old" {
		t.Errorf("open read %q, %v; want the held object's", b[:k], err)
	}
	if taken != 3 {
		t.Errorf("%d operations went through the pin, want 3", taken)
	}
}

// TestNameSwapByLaboon: a rename through laboon that swaps another object in
// at a fifo's name while the fifo is acted on by that name waits for the act,
// which reaches the fifo.
func TestNameSwapByLaboon(t *testing.T) {
	root, f := objectTree(t)
	at := func(n string) string { return filepath.Join(root, n) }
	if err := unix.Mkfifo(at("p"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, at("imp"), "x")
	if err := os.Chmod(at("imp"), 0o644); err != nil {
		t.Fatal(err)
	}
	fifoID := fileIDOf(t, at("p"))
	nodes := lookupAll(t, f, "p")

	blocked, done := make(chan struct{}, 1), make(chan error, 1)
	dirLockWaitHook = func() { blocked <- struct{}{} }
	ran := false
	nameCheckedHook = func(name string) {
		if name != "p" || ran {
			return
		}
		ran = true
		go func() { done <- f.RenameExchange(f.Root(), "p", f.Root(), "imp") }()
		select {
		case <-blocked:
		case err := <-done:
			done <- err
		}
	}
	t.Cleanup(func() { nameCheckedHook, dirLockWaitHook = nil, nil })

	mode := uint32(0o600)
	if err := nodes["p"].SetAttr(core.AttrUpdate{Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Fatal("no name check ran")
	}
	if id := fileIDOf(t, at("imp")); id != fifoID {
		t.Fatalf("exchange left %v at imp, want the fifo %v", id, fifoID)
	}
	for name, want := range map[string]os.FileMode{"imp": 0o600, "p": 0o644} {
		fi, err := os.Lstat(at(name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", name, fi.Mode().Perm(), want)
		}
	}
}
