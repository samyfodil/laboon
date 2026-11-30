//go:build darwin || linux

package hostfs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

// TestSocketFollowsOutsideRename: a socket bound and reached in a held
// directory lands in that directory where a rename made outside laboon moved
// it.
func TestSocketFollowsOutsideRename(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "o", "p"), 0o755); err != nil {
		t.Fatal(err)
	}
	fs := Dir(root).(*HostDirFS)
	p, err := fs.LookupPath(fs.Root(), "o/p")
	if err != nil {
		t.Fatal(err)
	}
	defer core.Hold(p)()
	if err := os.Rename(filepath.Join(root, "o"), filepath.Join(root, "q")); err != nil {
		t.Fatal(err)
	}
	ls, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(ls)
	s, err := fs.BindSocket(p, "s", func(addr string) error {
		if err := unix.Bind(ls, &unix.SockaddrUnix{Name: addr}); err != nil {
			return err
		}
		return unix.Listen(ls, 1)
	})
	if err != nil {
		t.Fatalf("bind in a directory moved outside: %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(root, "q", "p", "s")); err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("the socket is not in the moved directory: %v", err)
	}
	if err := os.Rename(filepath.Join(root, "q"), filepath.Join(root, "r")); err != nil {
		t.Fatal(err)
	}
	err = fs.ReachSocket(s, func(addr string) error {
		c, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			return err
		}
		defer unix.Close(c)
		return unix.Connect(c, &unix.SockaddrUnix{Name: addr})
	})
	if err != nil {
		t.Fatalf("connect to a socket moved outside: %v", err)
	}
}
