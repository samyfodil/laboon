package hostfs

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBindSockSwapProof proves a bound socket lands in the directory the walk
// reached even when a junction replaces that directory before Winsock binds:
// the bind's path is the supervisor's own, and the socket is renamed into the
// held directory, never through the guest's tree.
func TestBindSockSwapProof(t *testing.T) {
	for name := range walkFSes("") {
		t.Run(name, func(t *testing.T) {
			root, outside := walkTree(t)
			fs := walkFSes(root)[name]
			b := filepath.Join(root, "a", "b")
			var l net.Listener
			err := fs.hBindSock(filepath.Join(b, "s"), func(addr string) error {
				if strings.HasPrefix(strings.ToLower(addr), strings.ToLower(root)) {
					t.Errorf("bind address %s is in the guest's tree", addr)
				}
				if err := os.Rename(b, b+".moved"); err != nil {
					t.Fatal(err)
				}
				junction(t, b, filepath.Join(outside, "b"))
				var err error
				l, err = net.Listen("unix", addr)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			if _, err := os.Lstat(filepath.Join(outside, "b", "s")); err == nil {
				t.Fatal("the socket was bound through the junction")
			}
			fi, err := fs.hLstat(filepath.Join(b+".moved", "s"))
			if err != nil || fi.Mode()&os.ModeSocket == 0 {
				t.Fatalf("socket in the walked directory: %v, %v", fi, err)
			}
			if err := fs.hReachSock(filepath.Join(b+".moved", "s"), func(addr string) error {
				c, err := net.Dial("unix", addr)
				if err == nil {
					c.Close()
				}
				return err
			}); err != nil {
				t.Fatalf("connect to the renamed socket: %v", err)
			}
		})
	}
}

// TestBindSockExclusive: binding over an existing name is EADDRINUSE and
// leaves both the name and the supervisor's directory as they were.
func TestBindSockExclusive(t *testing.T) {
	root, _ := walkTree(t)
	fs := walkFSes(root)["fast"]
	var addr string
	err := fs.hBindSock(filepath.Join(root, "x"), func(a string) error {
		addr = a
		l, err := net.Listen("unix", a)
		if err == nil {
			t.Cleanup(func() { l.Close() })
		}
		return err
	})
	if !errors.Is(err, lxEADDRINUSE) {
		t.Fatalf("bind over a file: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "x")); err != nil || string(b) != "data" {
		t.Fatalf("x = %q, %v after the bind", b, err)
	}
	if _, err := os.Lstat(filepath.Dir(addr)); !os.IsNotExist(err) {
		t.Fatalf("the bind's directory %s is left: %v", filepath.Dir(addr), err)
	}
}
