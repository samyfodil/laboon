package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// TestMountFollowsOtherNamespace runs testdata/mountfollow.c: a mount made
// in a child mount namespace follows a rename the parent makes above it,
// and is detached when the parent removes its directory, as on Linux.
func TestMountFollowsOtherNamespace(t *testing.T) {
	root, prog := guestRoot(t, "mountfollow")
	var o bytes.Buffer
	code, err := Run(context.Background(), prog, Config{Args: []string{"mountfollow", "/tmp", "ns"}, RootFS: HostRoot(root), Stdout: &o, Stderr: &o})
	if err != nil || code != 0 || !strings.Contains(o.String(), "done fails=0") {
		t.Errorf("code=%d err=%v\n%s", code, err, o.String())
	}
}

// TestBindFollowsRename runs testdata/mountfollow.c with a Config.Mounts
// bind below a directory the guest renames: the bind moves along.
func TestBindFollowsRename(t *testing.T) {
	root, prog := guestRoot(t, "mountfollow")
	if err := os.MkdirAll(filepath.Join(root, "tmp", "x", "bind"), 0o755); err != nil {
		t.Fatal(err)
	}
	host := t.TempDir()
	if err := os.WriteFile(filepath.Join(host, "marker"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var o bytes.Buffer
	cfg := Config{
		Args:   []string{"mountfollow", "/tmp/x", "bind"},
		RootFS: HostRoot(root),
		Mounts: []Mount{{Guest: "/tmp/x/bind", FS: hostfs.Dir(host)}},
		Stdout: &o,
		Stderr: &o,
	}
	code, err := Run(context.Background(), prog, cfg)
	if err != nil || code != 0 || !strings.Contains(o.String(), "done fails=0") {
		t.Errorf("code=%d err=%v\n%s", code, err, o.String())
	}
}

// TestMountFollowsOutsideRename runs testdata/mountfollow.c with its mount
// in a host bind: a rename the host makes above the mount point carries the
// mount along, and umount finds it at the new path.
func TestMountFollowsOutsideRename(t *testing.T) {
	root, prog := guestRoot(t, "mountfollow")
	host := t.TempDir()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	cfg := Config{
		Args:   []string{"mountfollow", "/bind", "outside"},
		RootFS: HostRoot(root),
		Mounts: []Mount{{Guest: "/bind", FS: hostfs.Dir(host)}},
		Stdin:  inR,
		Stdout: outW,
		Stderr: outW,
	}
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := Run(context.Background(), prog, cfg)
		outW.Close()
		done <- result{code, err}
	}()
	sc := bufio.NewScanner(outR)
	var o strings.Builder
	for sc.Scan() {
		o.WriteString(sc.Text() + "\n")
		if sc.Text() == "ready" {
			if err := os.Rename(filepath.Join(host, "mf", "a"), filepath.Join(host, "mf", "b")); err != nil {
				t.Error(err)
			}
			inW.Write([]byte("\n"))
		}
	}
	inW.Close()
	r := <-done
	if r.err != nil || r.code != 0 || !strings.Contains(o.String(), "done fails=0") {
		t.Errorf("code=%d err=%v\n%s", r.code, r.err, o.String())
	}
}
