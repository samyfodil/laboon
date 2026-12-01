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
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// TestCwdIdentity runs testdata/cwdident.c in the image root's writable
// layer, in a host bind and in an in-memory mount: the working directory
// moves with a rename above it, and once removed it resolves no name, even
// after a new directory takes its path, while ".." still leaves it.
func TestCwdIdentity(t *testing.T) {
	for _, dir := range []string{"/tmp", "/bind", "/mem"} {
		root, prog := guestRoot(t, "cwdident")
		cfg := Config{
			Args:   []string{"cwdident", dir},
			RootFS: HostRoot(root),
			Mounts: []Mount{{Guest: "/bind", FS: hostfs.Dir(t.TempDir())}, {Guest: "/mem", FS: memfs.NewMemFS()}},
		}
		var o bytes.Buffer
		cfg.Stdout, cfg.Stderr = &o, &o
		code, err := Run(context.Background(), prog, cfg)
		if err != nil || code != 0 || !strings.Contains(o.String(), "done fails=0") {
			t.Errorf("%s: code=%d err=%v\n%s", dir, code, err, o.String())
		}
	}
}

// TestCwdSwapRace runs testdata/cwdswap.c in the image root's writable layer
// and in a host bind: names made relative to the working directory and to a
// directory descriptor land in that directory while another thread keeps
// exchanging it with a sibling.
func TestCwdSwapRace(t *testing.T) {
	for _, dir := range []string{"/tmp", "/bind"} {
		root, prog := guestRoot(t, "cwdswap")
		cfg := Config{
			Args:   []string{"cwdswap", dir},
			RootFS: HostRoot(root),
			Mounts: []Mount{{Guest: "/bind", FS: hostfs.Dir(t.TempDir())}},
		}
		var o bytes.Buffer
		cfg.Stdout, cfg.Stderr = &o, &o
		code, err := Run(context.Background(), prog, cfg)
		if err != nil || code != 0 || !strings.Contains(o.String(), "swaps>0 1\ndone fails=0") {
			t.Errorf("%s: code=%d err=%v\n%s", dir, code, err, o.String())
		}
	}
}

// TestCwdFollowsOutsideRename runs testdata/cwdident.c's outside mode in a
// host bind: while the guest waits with its working directory in o/p, the host
// renames o to q, and the guest finds its working directory at q/p, as on
// Linux.
func TestCwdFollowsOutsideRename(t *testing.T) { outsideRename(t, "outside") }

// TestDirFdFollowsOutsideRename is TestCwdFollowsOutsideRename with
// directory descriptions of o and o/p open across the rename: their links,
// the names below them and ".." follow the directories, and holding them
// does not stop the host's rename.
func TestDirFdFollowsOutsideRename(t *testing.T) { outsideRename(t, "outside-fd") }

// TestFileFollowsOutsideRename is TestCwdFollowsOutsideRename with an O_PATH
// and a read description of o/p/g open across the rename: their links follow
// the file, and a linkat through the read one links it.
func TestFileFollowsOutsideRename(t *testing.T) { outsideRename(t, "outside-file") }

func outsideRename(t *testing.T, mode string) {
	root, prog := guestRoot(t, "cwdident")
	host := t.TempDir()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	cfg := Config{
		Args:   []string{"cwdident", "/bind", mode},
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
			if err := os.Rename(filepath.Join(host, "cwdident", "o"), filepath.Join(host, "cwdident", "q")); err != nil {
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

// TestFifoIdentity runs testdata/fifoident.c in the image root's writable
// layer and in a host bind: a FIFO open meets the FIFO object through any of
// its names, and never the FIFO that later takes one of them.
func TestFifoIdentity(t *testing.T) {
	for _, dir := range []string{"/tmp", "/bind"} {
		root, prog := guestRoot(t, "fifoident")
		cfg := Config{
			Args:   []string{"fifoident", dir},
			RootFS: HostRoot(root),
			Mounts: []Mount{{Guest: "/bind", FS: hostfs.Dir(t.TempDir())}},
		}
		var o bytes.Buffer
		cfg.Stdout, cfg.Stderr = &o, &o
		code, err := Run(context.Background(), prog, cfg)
		if err != nil || code != 0 || !strings.Contains(o.String(), "done fails=0") {
			t.Errorf("%s: code=%d err=%v\n%s", dir, code, err, o.String())
		}
	}
}

// TestRootFollowsOutsideRename runs testdata/rootident.c in a host bind: while
// the guest waits chrooted in r, the host renames r to r2 and makes a new r;
// absolute names still resolve in the directory the guest entered, as on
// Linux.
func TestRootFollowsOutsideRename(t *testing.T) { outsideRoot(t, "") }

// TestRootRemovedOutside is TestRootFollowsOutsideRename with r removed
// instead: absolute names reach nothing but the removed root itself.
func TestRootRemovedOutside(t *testing.T) { outsideRoot(t, "removed") }

func outsideRoot(t *testing.T, mode string) {
	root, prog := guestRoot(t, "rootident")
	host := t.TempDir()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	cfg := Config{
		Args:   []string{"rootident", "/bind", mode},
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
			var err error
			if mode == "removed" {
				err = os.RemoveAll(filepath.Join(host, "r"))
			} else {
				err = os.Rename(filepath.Join(host, "r"), filepath.Join(host, "r2"))
			}
			if err != nil {
				t.Error(err)
			}
			if err := os.Mkdir(filepath.Join(host, "r"), 0o755); err != nil {
				t.Error(err)
			}
			if err := os.WriteFile(filepath.Join(host, "r", "impostor"), nil, 0o644); err != nil {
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
	if _, err := os.Stat(filepath.Join(host, "r2", "made")); mode == "" && err != nil {
		t.Error(err)
	}
}
