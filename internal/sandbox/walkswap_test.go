package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"strings"
	"sync"
	"testing"

	"github.com/samyfodil/laboon/internal/namespace"
)

// renameIn renames op to np in g's view as a rename(2) by another process
// would, for a swap between a call's walk and its use of what it found.
func renameIn(g *dguest, op, np string) error {
	o, e := g.walkLoc(lxAtFdcwd, op, false, true)
	if e != 0 {
		return lxErr(e)
	}
	n, e := g.walkLoc(lxAtFdcwd, np, false, true)
	if e != 0 {
		return lxErr(e)
	}
	od, e := g.dirOf(o)
	if e != 0 {
		return lxErr(e)
	}
	nd, e := g.dirOf(n)
	if e != 0 {
		return lxErr(e)
	}
	if err := od.FS.Rename(od.Node, path.Base(op), nd.Node, path.Base(np)); err != nil {
		return err
	}
	g.ov.retarget(op, np, false)
	g.dfs.moveCwds(op, np, false)
	g.moveMounts(op, np, false)
	return nil
}

// runSwapped runs script in busybox sh; the first time the walk of op finds
// at, the renames in swaps are made before the call goes on.
func runSwapped(t *testing.T, op, at string, swaps [][2]string, script string) string {
	t.Helper()
	var once sync.Once
	var herr error
	hit := false
	walkedHook = func(g *dguest, o string, loc namespace.Loc) {
		if o != op || loc.Path != at {
			return
		}
		once.Do(func() {
			hit = true
			for _, s := range swaps {
				if err := renameIn(g, s[0], s[1]); err != nil {
					herr = fmt.Errorf("rename %s to %s: %w", s[0], s[1], err)
					return
				}
			}
		})
	}
	t.Cleanup(func() { walkedHook = nil })
	var o bytes.Buffer
	code, err := Run(context.Background(), "/bin/busybox", Config{
		Args:   []string{"sh", "-c", "/bin/busybox --install -s /bin; " + script},
		Env:    []string{"PATH=/bin"},
		Stdout: &o, Stderr: &o, RootFS: HostRoot(busyboxRoot(t)),
	})
	if err != nil || code != 0 || herr != nil || !hit {
		t.Fatalf("code=%d err=%v swap hit=%v err=%v out=%q", code, err, hit, herr, o.String())
	}
	return o.String()
}

// An execve runs the file its walk found, though another one took its name
// before the program was opened. (A #! script's interpreter opens the script
// by its name, as on Linux, so the program here is an ELF: busybox, as echo.)
func TestExecWalkedSwap(t *testing.T) {
	out := runSwapped(t, "exec", "/t/echo", [][2]string{{"/t/echo", "/t/orig"}, {"/t/decoy", "/t/echo"}},
		`mkdir /t && cp /bin/busybox /t/echo && printf '#!/bin/sh\necho DECOY\n' >/t/decoy && chmod 755 /t/decoy && /t/echo ORIG; echo end`)
	if out != "ORIG\nend\n" {
		t.Fatalf("out = %q, want the walked program's", out)
	}
}

// A mount goes on the directory its walk found, wherever a rename took it
// before the mount was made, not on the one that took its name.
func TestMountWalkedSwap(t *testing.T) {
	out := runSwapped(t, "mount", "/t/mp", [][2]string{{"/t/mp", "/t/moved"}, {"/t/decoy", "/t/mp"}},
		`mkdir -p /t/mp /t/decoy && touch /t/mp/orig /t/decoy/decoyfile && mount -t tmpfs none /t/mp && ls /t/moved && echo -- && ls /t/mp`)
	if out != "--\ndecoyfile\n" {
		t.Fatalf("out = %q, want the tmpfs on the walked directory", out)
	}
}

// A bind mounts the source its walk found.
func TestBindWalkedSwap(t *testing.T) {
	out := runSwapped(t, "bind", "/t/src", [][2]string{{"/t/src", "/t/moved"}, {"/t/decoy", "/t/src"}},
		`mkdir -p /t/src /t/decoy /t/mp && touch /t/src/orig /t/decoy/decoyfile && mount --bind /t/src /t/mp && ls /t/mp`)
	if out != "orig\n" {
		t.Fatalf("out = %q, want the walked source bound", out)
	}
}

// An umount detaches the mount its walk found, though a rename above it put
// another mount at that path.
func TestUmountWalkedSwap(t *testing.T) {
	out := runSwapped(t, "umount", "/t/a/m", [][2]string{{"/t/a", "/t/x"}, {"/t/b", "/t/a"}},
		`mkdir /t && mount -t tmpfs none /t && mkdir -p /t/a/m /t/b/m && mount -t tmpfs none /t/a/m && mount -t tmpfs none /t/b/m && `+
			`touch /t/a/m/A /t/b/m/B && umount /t/a/m && ls /t/x/m && echo -- && ls /t/a/m`)
	if out != "--\nB\n" {
		t.Fatalf("out = %q, want the walked mount detached", out)
	}
}

// setns through a bound namespace file joins the namespace bound on that
// file, wherever a rename took it, and a file that took its name pins none.
func TestSetnsHeldBind(t *testing.T) {
	out := runSwapped(t, "mount", "/t/nst/x", nil,
		`mkdir -p /t/nst && touch /t/nst/x && mount --bind /proc/self/ns/net /t/nst/x && readlink /proc/self/ns/net && `+
			`mv /t/nst /t/old && mkdir /t/nst && touch /t/nst/x && `+
			`nsenter --net=/t/old/x readlink /proc/self/ns/net && nsenter --net=/t/nst/x readlink /proc/self/ns/net`)
	l := strings.Split(strings.TrimSpace(out), "\n")
	if len(l) != 3 || l[0] != l[1] || l[2] == l[0] {
		t.Fatalf("out = %q, want the moved file's namespace the bound one and the new file's another", out)
	}
}
