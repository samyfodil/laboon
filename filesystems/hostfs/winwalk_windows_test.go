//go:build windows

package hostfs

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// walkFSes are the two walks a WinFS does: the object in one call from the
// layer directory when no name needs its case checked, its parent first when
// the last name does.
func walkFSes(root string) map[string]*WinFS {
	fast := &WinFS{rootAbs: root}
	fast.addAnchor(root, false)
	exact := &WinFS{rootAbs: root}
	exact.addAnchor(root, true)
	return map[string]*WinFS{"fast": fast, "exact": exact}
}

// walkTree makes root\a\b\f and root\x, and outside\b\f, the tree a reparse
// point swapped in for a or b would lead to.
func walkTree(t *testing.T) (root, outside string) {
	base := t.TempDir()
	root, outside = filepath.Join(base, "root"), filepath.Join(base, "outside")
	for _, d := range []string{filepath.Join(root, "a", "b", "empty"), filepath.Join(outside, "b", "empty")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(root, "a", "b", "f"), filepath.Join(root, "x"), filepath.Join(outside, "b", "f"), filepath.Join(outside, "f")} {
		if err := os.WriteFile(f, []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root, outside
}

func junction(t *testing.T, link, target string) {
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
}

func dirSymlink(t *testing.T, link, target string) {
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
}

// TestWalkRefusesSwappedReparse proves no WinFS operation leaves the root
// through a junction or directory symlink put in place of a directory on the
// way, at the top of the path or as the last directory, once the backend has
// already walked the real directory.
func TestWalkRefusesSwappedReparse(t *testing.T) {
	for _, kind := range []string{"junction", "symlink"} {
		for _, swap := range []string{"a", filepath.Join("a", "b")} {
			for name := range walkFSes("") {
				t.Run(kind+"/"+filepath.ToSlash(swap)+"/"+name, func(t *testing.T) {
					root, outside := walkTree(t)
					fs := walkFSes(root)[name]
					f := filepath.Join(root, "a", "b", "f")
					if _, err := fs.hLstat(f); err != nil {
						t.Fatalf("lstat before the swap: %v", err)
					}
					target := outside
					if swap != "a" {
						target = filepath.Join(outside, "b")
					}
					at := filepath.Join(root, swap)
					if err := os.Rename(at, at+".real"); err != nil {
						t.Fatal(err)
					}
					if kind == "junction" {
						junction(t, at, target)
					} else {
						dirSymlink(t, at, target)
					}
					refusedOps(t, fs, root, outside)
				})
			}
		}
	}
}

func refusedOps(t *testing.T, fs *WinFS, root, outside string) {
	in := func(rel string) string { return filepath.Join(root, "a", "b", rel) }
	secret := filepath.Join(outside, "b", "f")
	before, err := os.Stat(secret)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(op string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s went through the reparse point", op)
		}
	}
	if f, err := fs.hOpen(in("f"), os.O_RDONLY, 0); err == nil {
		f.Close()
		t.Error("open went through the reparse point")
	}
	if f, err := fs.hOpen(in("f"), os.O_WRONLY|os.O_TRUNC, 0); err == nil {
		f.Close()
		t.Error("open O_TRUNC went through the reparse point")
	}
	if f, err := fs.hOpen(in("new"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644); err == nil {
		f.Close()
		t.Error("create went through the reparse point")
	}
	_, err = fs.hLstat(in("f"))
	refused("lstat", err)
	_, err = fs.hReadDir(filepath.Join(root, "a", "b"))
	refused("readdir", err)
	_, err = fs.hReadlink(in("f"))
	refused("readlink", err)
	refused("mkdir", fs.hMkdir(in("nd"), 0o755))
	refused("symlink", fs.hSymlink("/t", in("sl")))
	refused("rename out", fs.hRename(in("f"), filepath.Join(root, "g"), false))
	refused("rename in", fs.hRename(filepath.Join(root, "x"), in("x"), false))
	refused("unlink", fs.hUnlink(in("f"), false))
	refused("rmdir", fs.hUnlink(in("empty"), true))
	refused("link out", fs.hLink(in("f"), filepath.Join(root, "l")))
	refused("link in", fs.hLink(filepath.Join(root, "x"), in("l")))
	refused("chmod", fs.hChmod(in("f"), 0o600))
	old := syscall.NsecToTimespec(time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	refused("utimes", fs.hUtimes(in("f"), old, old))
	refused("truncate", fs.hTruncate(in("f"), 0))

	if _, err := os.Stat(filepath.Join(outside, "b", "empty")); err != nil {
		t.Errorf("outside\\b\\empty: %v", err)
	}
	for _, n := range []string{"new", "nd", "sl", "x", "l"} {
		if _, err := os.Lstat(filepath.Join(outside, "b", n)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("outside\\b\\%s exists: %v", n, err)
		}
	}
	after, err := os.Stat(secret)
	if err != nil {
		t.Fatalf("outside file gone: %v", err)
	}
	if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("outside file changed: size %d mtime %v, was %d %v", after.Size(), after.ModTime(), before.Size(), before.ModTime())
	}
	for _, n := range []string{"x", "g", "l"} {
		_, err := os.Lstat(filepath.Join(root, n))
		if want := n == "x"; (err == nil) != want {
			t.Errorf("root\\%s: %v", n, err)
		}
	}
}

// TestWalkOps proves the operations work through the walk on both of its
// paths, and that a case-checking one refuses a name whose case differs.
func TestWalkOps(t *testing.T) {
	for name := range walkFSes("") {
		t.Run(name, func(t *testing.T) {
			root, _ := walkTree(t)
			fs := walkFSes(root)[name]
			in := func(rel string) string { return filepath.Join(root, "a", "b", rel) }
			if err := fs.hMkdir(in("d"), 0o750); err != nil {
				t.Fatal(err)
			}
			f, err := fs.hOpen(filepath.Join(in("d"), "n"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o640)
			if err != nil {
				t.Fatal(err)
			}
			f.WriteString("hello")
			f.Close()
			fi, err := fs.hLstat(filepath.Join(in("d"), "n"))
			if err != nil || fi.Size() != 5 || fi.Mode().Perm() != 0o640 {
				t.Fatalf("lstat = %v, %v", fi, err)
			}
			if fi, err := fs.hLstat(in("d")); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o750 {
				t.Fatalf("lstat dir = %v, %v", fi, err)
			}
			if err := fs.hSymlink("/etc/passwd", in("s")); err != nil {
				t.Fatal(err)
			}
			if got, err := fs.hReadlink(in("s")); err != nil || got != "/etc/passwd" {
				t.Fatalf("readlink = %q, %v", got, err)
			}
			if err := fs.hLink(filepath.Join(in("d"), "n"), in("hl")); err != nil {
				t.Fatal(err)
			}
			if fi, err := fs.hLstat(in("hl")); err != nil || fi.Sys().(*HostStat).nlink != 2 {
				t.Fatalf("link: %v, %v", fi, err)
			}
			if err := fs.hRename(in("hl"), filepath.Join(root, "moved"), false); err != nil {
				t.Fatal(err)
			}
			if err := fs.hRename(in("f"), filepath.Join(root, "moved"), false); err != nil {
				t.Fatalf("rename over a file: %v", err)
			}
			if err := fs.hMkdir(filepath.Join(root, "e"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := fs.hMkdir(in("d2"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := fs.hRename(in("d2"), filepath.Join(root, "e"), false); err != nil {
				t.Fatalf("rename over an empty directory: %v", err)
			}
			if err := fs.hRename(filepath.Join(root, "e"), in("d"), false); err == nil {
				t.Fatal("rename over a non-empty directory succeeded")
			}
			if err := fs.hUnlink(filepath.Join(root, "e", "missing"), false); err == nil {
				t.Fatal("unlink of a missing name succeeded")
			}
			f, err = fs.hOpen(filepath.Join(root, "moved"), os.O_WRONLY|os.O_TRUNC, 0)
			if err != nil {
				t.Fatal(err)
			}
			f.Close()
			if fi, err := fs.hLstat(filepath.Join(root, "moved")); err != nil || fi.Size() != 0 {
				t.Fatalf("after O_TRUNC: %v, %v", fi, err)
			}
			ents, err := fs.hReadDir(in(""))
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, e := range ents {
				names = append(names, e.Name())
			}
			if len(names) != 3 || names[0] != "d" || names[1] != "empty" || names[2] != "s" {
				t.Fatalf("readdir = %v", names)
			}
			if err := fs.hUnlink(in("d"), false); err == nil {
				t.Fatal("unlink of a directory succeeded")
			}
			if err := fs.hUnlink(filepath.Join(in("d"), "n"), false); err != nil {
				t.Fatal(err)
			}
			if err := fs.hUnlink(in("d"), true); err != nil {
				t.Fatal(err)
			}
			if _, err := fs.hLstat(in("d")); err == nil {
				t.Fatal("rmdir left the directory")
			}
			for _, p := range []string{filepath.Join(root, "a", "b", "S"), filepath.Join(root, "A")} {
				_, err = fs.hLstat(p)
				if (err == nil) != (name == "fast") {
					t.Fatalf("lstat of %s: %v", p, err)
				}
				f, err := fs.hOpen(p, os.O_RDONLY, 0)
				if err == nil {
					f.Close()
				}
				if (err == nil) != (name == "fast") {
					t.Fatalf("open of %s: %v", p, err)
				}
			}
		})
	}
}

// TestWalkVolume proves a path in no layer directory is walked from its
// volume's root and still refuses a reparse point on the way.
func TestWalkVolume(t *testing.T) {
	root, outside := walkTree(t)
	fs := &WinFS{}
	if _, err := fs.hLstat(filepath.Join(root, "a", "b", "f")); err != nil {
		t.Fatal(err)
	}
	at := filepath.Join(root, "a")
	if err := os.Rename(at, at+".real"); err != nil {
		t.Fatal(err)
	}
	junction(t, at, outside)
	if _, err := fs.hLstat(filepath.Join(root, "a", "b", "f")); err == nil {
		t.Fatal("lstat went through the junction")
	}
}

// TestWalkSocket proves an AF_UNIX socket's name, a reparse point, is still a
// socket at the end of a walk: stat reports it, connect reaches it, unlink
// removes it.
func TestWalkSocket(t *testing.T) {
	for name := range walkFSes("") {
		t.Run(name, func(t *testing.T) {
			root, _ := walkTree(t)
			fs := walkFSes(root)[name]
			p := filepath.Join(root, "a", "b", "s")
			var l net.Listener
			if err := fs.hBindSock(p, func(addr string) error {
				var err error
				l, err = net.Listen("unix", addr)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			fi, err := fs.hLstat(p)
			if err != nil || fi.Mode()&os.ModeSocket == 0 {
				t.Fatalf("lstat = %v, %v", fi, err)
			}
			if f, err := fs.hOpen(p, os.O_RDONLY, 0); err == nil {
				f.Close()
				t.Fatal("open of a socket succeeded")
			}
			if err := fs.hReachSock(p, func(addr string) error {
				c, err := net.Dial("unix", addr)
				if err == nil {
					c.Close()
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			ents, err := fs.hReadDir(filepath.Join(root, "a", "b"))
			if err != nil || len(ents) != 3 {
				t.Fatalf("readdir = %d, %v", len(ents), err)
			}
			if err := fs.hReachSock(filepath.Join(root, "a", "b", "f"), func(string) error { return nil }); !errors.Is(err, lxECONNREFUSED) {
				t.Fatalf("connect to a file: %v", err)
			}
			if err := fs.hUnlink(p, false); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestExchangeKeepsTempName proves the name an exchange parks a file under on
// a raw bind never replaces an entry the guest already has by that name.
func TestExchangeKeepsTempName(t *testing.T) {
	root := t.TempDir()
	a, d := filepath.Join(root, "a"), filepath.Join(root, "d")
	for _, f := range []string{a, d} {
		if err := os.WriteFile(f, []byte(filepath.Base(f)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	taken := filepath.Join(root, ".xchg-"+strconv.FormatUint(hostSeq.Load()+1, 10))
	if err := os.WriteFile(taken, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := NewRawHostFS(root).hRename(a, d, true); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]string{a: "d", d: "a", taken: "mine"} {
		if b, err := os.ReadFile(f); err != nil || string(b) != want {
			t.Errorf("%s = %q, %v; want %q", filepath.Base(f), b, err, want)
		}
	}
}

// TestWalkRefusesShortName proves a case-sensitive layer's names are its only
// ones: the 8.3 short name NTFS gives a long name reaches nothing, as a last
// name or on the way, while a long name shaped like one still works.
func TestWalkRefusesShortName(t *testing.T) {
	root := t.TempDir()
	if !SetCaseSensitive(root) {
		t.Fatal("the volume refused a case-sensitive directory")
	}
	long := filepath.Join(root, "longdirectoryname")
	if err := os.MkdirAll(filepath.Join(long, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "real~1"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !namesExact(root) {
		t.Fatal("a case-sensitive directory's names are not exact")
	}
	short := shortName(t, long)
	fs := &WinFS{rootAbs: root}
	fs.addAnchor(root, false)
	if _, err := fs.hLstat(filepath.Join(root, "longdirectoryname", "sub")); err != nil {
		t.Fatalf("long name: %v", err)
	}
	if _, err := fs.hLstat(filepath.Join(root, "real~1")); err != nil {
		t.Fatalf("a long name shaped like a short one: %v", err)
	}
	if short == "" {
		return
	}
	for _, p := range []string{filepath.Join(root, short), filepath.Join(root, short, "sub")} {
		if _, err := fs.hLstat(p); err == nil {
			t.Errorf("%s reached through the short name %s", p, short)
		}
	}
}

// shortName is the 8.3 short name NTFS gave the last name of p, or "" if it
// gave none (8.3 names off on the volume).
func shortName(t *testing.T, p string) string {
	in, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 1024)
	n, err := syscall.GetShortPathName(in, &buf[0], uint32(len(buf)))
	if err != nil {
		t.Fatal(err)
	}
	s := filepath.Base(syscall.UTF16ToString(buf[:n]))
	if s == filepath.Base(p) {
		return ""
	}
	return s
}
