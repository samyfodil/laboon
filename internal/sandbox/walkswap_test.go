package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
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
	return runSwappedIn(t, busyboxRoot(t), op, at, swaps, script)
}

// runSwappedIn is runSwapped in the busybox root root.
func runSwappedIn(t *testing.T, root, op, at string, swaps [][2]string, script string) string {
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
		Stdout: &o, Stderr: &o, RootFS: HostRoot(root),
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
	needLowGuest(t)
	out := runSwapped(t, "exec", "/t/echo", [][2]string{{"/t/echo", "/t/orig"}, {"/t/decoy", "/t/echo"}},
		`mkdir /t && cp /bin/busybox /t/echo && printf '#!/bin/sh\necho DECOY\n' >/t/decoy && chmod 755 /t/decoy && /t/echo ORIG; echo end`)
	if out != "ORIG\nend\n" {
		t.Fatalf("out = %q, want the walked program's", out)
	}
}

// A mount goes on the directory its walk found, wherever a rename took it
// before the mount was made, not on the one that took its name.
func TestMountWalkedSwap(t *testing.T) {
	needLowGuest(t)
	out := runSwapped(t, "mount", "/t/mp", [][2]string{{"/t/mp", "/t/moved"}, {"/t/decoy", "/t/mp"}},
		`mkdir -p /t/mp /t/decoy && touch /t/mp/orig /t/decoy/decoyfile && mount -t tmpfs none /t/mp && ls /t/moved && echo -- && ls /t/mp`)
	if out != "--\ndecoyfile\n" {
		t.Fatalf("out = %q, want the tmpfs on the walked directory", out)
	}
}

// A bind mounts the source its walk found, also when a namespace file took
// its name: what is bound, and how, is decided by the one walk.
func TestBindWalkedSwap(t *testing.T) {
	needLowGuest(t)
	for _, decoy := range []string{"mkdir /t/decoy && touch /t/decoy/decoyfile", "ln -s /proc/self/ns/net /t/decoy"} {
		out := runSwapped(t, "bind", "/t/src", [][2]string{{"/t/src", "/t/moved"}, {"/t/decoy", "/t/src"}},
			`mkdir -p /t/src /t/mp && touch /t/src/orig && `+decoy+` && mount --bind /t/src /t/mp && ls /t/mp`)
		if out != "orig\n" {
			t.Fatalf("decoy %q: out = %q, want the walked source bound", decoy, out)
		}
	}
}

// A #! script runs under the interpreter its walk found, though another file
// took the interpreter's name before it was opened.
func TestInterpWalkedSwap(t *testing.T) {
	needLowGuest(t)
	out := runSwapped(t, "interp", "/t/sh", [][2]string{{"/t/sh", "/t/orig"}, {"/t/decoy", "/t/sh"}},
		`mkdir /t && cp /bin/busybox /t/sh && printf '#!/bin/sh\necho DECOY\n' >/t/decoy && chmod 755 /t/decoy && `+
			`printf '#!/t/sh\necho ORIG\n' >/t/script && chmod 755 /t/script && /t/script; echo end`)
	if out != "ORIG\nend\n" {
		t.Fatalf("out = %q, want the walked interpreter's", out)
	}
}

// A dynamic program is loaded by the PT_INTERP loader its walk found, though
// another file took the loader's name before it was opened.
func TestPTInterpWalkedSwap(t *testing.T) {
	needLowGuest(t)
	root := busyboxRoot(t)
	ld := "/lib/ld-musl-" + map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH] + ".so.1"
	for at, member := range map[string]string{"/dyn/busybox": "./bin/busybox", ld: "." + ld} {
		b := apkFile(t, alpinePins[runtime.GOARCH][0], member)
		dst := filepath.Join(root, filepath.FromSlash(at))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out := runSwappedIn(t, root, "interp", ld, [][2]string{{ld, "/lib/orig"}, {"/lib/decoy", ld}},
		`ln -s busybox /dyn/echo && printf 'not a loader' >/lib/decoy && /dyn/echo ORIG; echo end`)
	if out != "ORIG\nend\n" {
		t.Fatalf("out = %q, want the program loaded by the walked loader", out)
	}
}

// An umount detaches the mount its walk found, though a rename above it put
// another mount at that path.
func TestUmountWalkedSwap(t *testing.T) {
	needLowGuest(t)
	out := runSwapped(t, "umount", "/t/a/m", [][2]string{{"/t/a", "/t/x"}, {"/t/b", "/t/a"}},
		`mkdir /t && mount -t tmpfs none /t && mkdir -p /t/a/m /t/b/m && mount -t tmpfs none /t/a/m && mount -t tmpfs none /t/b/m && `+
			`touch /t/a/m/A /t/b/m/B && umount /t/a/m && ls /t/x/m && echo -- && ls /t/a/m`)
	if out != "--\nB\n" {
		t.Fatalf("out = %q, want the walked mount detached", out)
	}
}

// setns through a bound namespace file joins the namespace bound on the file
// its open walked to, though a rename between the walk and the open put an
// unbound file at that name; through that plain file it is EINVAL, as on Linux.
func TestSetnsWalkedSwap(t *testing.T) {
	needLowGuest(t)
	out := runSwapped(t, "open", "/t/nst/x", [][2]string{{"/t/nst", "/t/old"}, {"/t/new", "/t/nst"}},
		`mkdir -p /t/a /t/new && touch /t/a/x /t/new/x && mv /t/a /t/nst && mount --bind /proc/self/ns/net /t/nst/x && `+
			`readlink /proc/self/ns/net && nsenter --net=/t/nst/x readlink /proc/self/ns/net && `+
			`{ nsenter --net=/t/nst/x readlink /proc/self/ns/net 2>/dev/null || echo refused; }`)
	l := strings.Split(strings.TrimSpace(out), "\n")
	if len(l) != 3 || l[0] != l[1] || l[2] != "refused" {
		t.Fatalf("out = %q, want the walked file's namespace the bound one and the new file refused", out)
	}
}

// A namespace bind is a mount on the name it was made on, as on Linux: its
// target is not opened (a FIFO target does not block it), another hard link
// to the file is not the namespace file and can be removed, and the bound
// name cannot be until it is unmounted.
func TestNsBindOnName(t *testing.T) {
	needLowGuest(t)
	code, out := runBusybox(t, `mkdir /t && mkfifo /t/f && mount --bind /proc/self/ns/net /t/f && stat -f -c %t /t/f && umount /t/f && `+
		`touch /t/a && ln /t/a /t/b && mount --bind /proc/self/ns/net /t/a && stat -f -c %t /t/a && stat -f -c %t /t/b && `+
		`rm /t/b && echo removed && { rm /t/a 2>/dev/null || echo busy; } && umount /t/a && rm /t/a && ls /t`)
	l := strings.Split(out, "\n")
	if code != 0 || len(l) != 7 || l[0] != "6e736673" || l[1] != "6e736673" || l[2] == "6e736673" || strings.Join(l[3:], "\n") != "removed\nbusy\nf\n" {
		t.Fatalf("code = %d, out = %q", code, out)
	}
}

// setns through a bound namespace file joins the namespace bound on that
// file, wherever a rename took it, and a file that took its name is not a
// namespace file: setns through it is EINVAL.
func TestSetnsHeldBind(t *testing.T) {
	needLowGuest(t)
	out := runSwapped(t, "mount", "/t/nst/x", nil,
		`mkdir -p /t/nst && touch /t/nst/x && mount --bind /proc/self/ns/net /t/nst/x && readlink /proc/self/ns/net && `+
			`mv /t/nst /t/old && mkdir /t/nst && touch /t/nst/x && `+
			`nsenter --net=/t/old/x readlink /proc/self/ns/net && { nsenter --net=/t/nst/x readlink /proc/self/ns/net 2>/dev/null || echo refused; }`)
	l := strings.Split(strings.TrimSpace(out), "\n")
	if len(l) != 3 || l[0] != l[1] || l[2] != "refused" {
		t.Fatalf("out = %q, want the moved file's namespace the bound one and the new file refused", out)
	}
}
