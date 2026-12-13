package hostfs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
)

func TestDiskFSFaithfulMetadata(t *testing.T) {
	root := t.TempDir()
	d := NewDiskFS(root)

	// A file the guest owns as 1000:1000 with a sub-floor mode 0400.
	n, err := d.WriteFile(d.Root(), "secret", core.CreateSpec{Kind: core.Reg, Mode: 0o400, Uid: 1000, Gid: 1000}, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := n.Stat(); a.Mode != 0o400 || a.Uid != 1000 || a.Gid != 1000 {
		t.Fatalf("secret stat = %+v, want mode 0400 uid/gid 1000", a)
	}
	// The host file must stay writable to the unprivileged host owner despite the
	// guest 0400, or copy-up could not write it.
	if fh, err := n.Open(1 /*O_WRONLY*/); err != nil {
		t.Fatalf("sub-floor file not host-writable: %v", err)
	} else {
		fh.Close()
	}

	// A device node the host cannot really create.
	dev, err := d.Create(d.Root(), "null", core.CreateSpec{Kind: core.Chardev, Rdev: 259, Mode: 0o666})
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := dev.Stat(); a.Kind != core.Chardev || a.Rdev != 259 {
		t.Fatalf("device stat = %+v, want Chardev rdev 259", a)
	}

	// Persist and reload: the sidecar must restore owner, sub-floor mode and the
	// special-node kind.
	if err := d.Save(); err != nil {
		t.Fatal(err)
	}
	d2 := NewDiskFS(root)
	s2, err := d2.Lookup(d2.Root(), "secret")
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := s2.Stat(); a.Uid != 1000 || a.Mode != 0o400 {
		t.Fatalf("reloaded secret = %+v, want uid 1000 mode 0400", a)
	}
	n2, err := d2.Lookup(d2.Root(), "null")
	if err != nil {
		t.Fatal(err)
	}
	if n2.Kind() != core.Chardev {
		t.Fatalf("reloaded device kind = %v, want Chardev", n2.Kind())
	}
}

// A saved DiskFS never keeps the guest metadata of a file it deleted: a file
// made later at the name, after the tree is reloaded, is the new file's own.
func TestDiskFSSaveDropsDeleted(t *testing.T) {
	dir := t.TempDir()
	d := NewDiskFS(dir)
	if _, err := d.Create(d.Root(), "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644, Uid: 1000, Gid: 1000}); err != nil {
		t.Fatal(err)
	}
	if err := d.Save(); err != nil {
		t.Fatal(err)
	}
	d = NewDiskFS(dir)
	if err := d.Remove(d.Root(), "f", false); err != nil {
		t.Fatal(err)
	}
	if err := d.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	d = NewDiskFS(dir)
	n, err := d.Lookup(d.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	if a, err := n.Stat(); err != nil || a.Uid != 0 || a.Gid != 0 {
		t.Errorf("the new f reads owned by %d:%d %v, the deleted file's owner", a.Uid, a.Gid, err)
	}
}

// TestHostDirIdentity proves each object of a host-directory FileSystem over
// os, a symlink included, has an identity of its own, the one every name of
// it reports, kept across a rename.
func TestHostDirIdentity(t *testing.T) {
	for name, fsys := range map[string]core.WriteFileSystem{"DirFS": NewDirFS(t.TempDir()).(core.WriteFileSystem), "DiskFS": NewDiskFS(t.TempDir())} {
		t.Run(name, func(t *testing.T) {
			must := func(n core.Node, err error) core.Node {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
				return n
			}
			root := fsys.Root()
			d := must(fsys.Create(root, "d", core.CreateSpec{Kind: core.Dir, Mode: 0o755}))
			a := must(fsys.WriteFile(root, "a", core.CreateSpec{Mode: 0o644}, []byte("a")))
			b := must(fsys.WriteFile(d, "b", core.CreateSpec{Mode: 0o644}, []byte("b")))
			l := must(fsys.Link(root, "l", b))
			s := must(fsys.Create(d, "s", core.CreateSpec{Kind: core.Symlink, Target: "b"}))
			seen := map[core.NodeID]string{}
			for p, n := range map[string]core.Node{"/": root, "d": d, "a": a, "d/b": b, "d/s": s} {
				if q, ok := seen[n.ID()]; ok {
					t.Errorf("%s and %s share identity %v", p, q, n.ID())
				}
				seen[n.ID()] = p
			}
			if l.ID() != b.ID() {
				t.Errorf("hard link l = %v, d/b = %v", l.ID(), b.ID())
			}
			if n := must(fsys.Lookup(root, "a")); n.ID() != a.ID() {
				t.Errorf("a looked up again = %v, made as %v", n.ID(), a.ID())
			}
			if err := fsys.Rename(root, "a", d, "a2"); err != nil {
				t.Fatal(err)
			}
			if n := must(fsys.Lookup(d, "a2")); n.ID() != a.ID() {
				t.Errorf("a renamed to d/a2 = %v, was %v", n.ID(), a.ID())
			}
		})
	}
}

// A listed entry carries the inode its node reports, never 0, which glibc's
// readdir skips as deleted (#170).
func TestReadDirInodes(t *testing.T) {
	for name, fs := range map[string]core.FileSystem{"DiskFS": NewDiskFS(t.TempDir()), "DirFS": NewDirFS(t.TempDir())} {
		t.Run(name, func(t *testing.T) {
			if _, err := fs.Create(fs.Root(), "a", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err != nil {
				t.Fatal(err)
			}
			d, err := fs.Create(fs.Root(), "d", core.CreateSpec{Kind: core.Dir, Mode: 0o755})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fs.Create(d, "b", core.CreateSpec{Kind: core.Reg, Mode: 0o644}); err != nil {
				t.Fatal(err)
			}
			for _, dir := range []core.Node{fs.Root(), d} {
				ents, err := fs.ReadDir(dir)
				if err != nil || len(ents) == 0 {
					t.Fatalf("ReadDir: %v %v", ents, err)
				}
				for _, e := range ents {
					n, err := fs.Lookup(dir, e.Name)
					if err != nil {
						t.Fatal(err)
					}
					if e.Ino == 0 || e.Ino != n.ID().Ino {
						t.Errorf("%s: d_ino %d, node ino %d", e.Name, e.Ino, n.ID().Ino)
					}
				}
			}
		})
	}
}

// A DiskFS reports the statfs of the host filesystem it is on, so an overlay
// with a DiskFS top reports it too (#170).
func TestDiskFSStatFS(t *testing.T) {
	var d core.FileSystem = NewDiskFS(t.TempDir())
	sf, ok := d.(core.StatFSer)
	if !ok {
		t.Fatal("DiskFS has no StatFS")
	}
	s, err := sf.StatFS(d.Root())
	if err != nil || s.Bsize == 0 || s.Blocks == 0 {
		t.Fatalf("StatFS = %+v, %v", s, err)
	}
}

// A DiskFS node's stat and its open file's fstat agree, as glibc's ldconfig
// requires: it keys its cache on a path's stat and inserts the fstat (#170).
func TestDiskFSStatMatchesFstat(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	n, err := d.WriteFile(d.Root(), "lib.so", core.CreateSpec{Kind: core.Reg, Mode: 0o4755}, []byte("elf"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := n.Stat()
	if err != nil {
		t.Fatal(err)
	}
	f, err := n.Open(os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	b := i.Attr()
	if a.Ctime == 0 || a.Ctime != b.Ctime || a.Mtime != b.Mtime || a.Size != b.Size || a.Mode != b.Mode || n.ID() != i.ID() {
		t.Fatalf("stat %+v %v\nfstat %+v %v", a, n.ID(), b, i.ID())
	}
}

func TestDiskFSSymlinkSize(t *testing.T) {
	d := NewDiskFS(t.TempDir())
	n, err := d.Create(d.Root(), "l", core.CreateSpec{Kind: core.Symlink, Mode: 0o777, Target: "/etc/hosts"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := n.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if a.Size != int64(len("/etc/hosts")) || a.Target != "/etc/hosts" {
		t.Fatalf("symlink size %d target %q, want %d /etc/hosts", a.Size, a.Target, len("/etc/hosts"))
	}
}
