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

// TestDirListFollowsRename runs testdata/dirlist.c in the image root's
// writable layer, in a host bind and in an in-memory mount: a directory
// descriptor lists the directory it opened after it, or a directory above
// it, is renamed and an impostor takes its name, also when the rename goes
// through a second mount of the tree (a guest bind mount of the image root's
// too), which moves no name the descriptor was opened by, and when the directory lies in the image's lower layer, which
// the rename copies up. One of a directory the guest removes stats with no
// links and lists nothing, and so do ones of a reaped child's /proc/<pid>.
func TestDirListFollowsRename(t *testing.T) {
	host := t.TempDir()
	mem := memfs.NewMemFS()
	for _, c := range [][]string{
		{"/tmp"},
		{"/bind"},
		{"/bind", "alias=/bind2"},
		{"/mem"},
		{"/mem", "alias=/mem2"},
		{"/tmp", "lower=/low"},
		{"/tmp", "bind=/mnt"},
		{"/tmp", "proc"},
	} {
		root, prog := guestRoot(t, "dirlist")
		if err := os.MkdirAll(filepath.Join(root, "low"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "low", "lo"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(filepath.Join(host, "dirlist")); err != nil {
			t.Fatal(err)
		}
		cfg := Config{
			Args:   append([]string{"dirlist"}, c...),
			RootFS: HostRoot(root),
			Mounts: []Mount{
				{Guest: "/bind", FS: hostfs.Dir(host)},
				{Guest: "/bind2", FS: hostfs.Dir(host)},
				{Guest: "/mem", FS: mem},
				{Guest: "/mem2", FS: mem},
			},
		}
		var o bytes.Buffer
		cfg.Stdout, cfg.Stderr = &o, &o
		code, err := Run(context.Background(), prog, cfg)
		if err != nil || code != 0 || !strings.Contains(o.String(), "done fails=0") {
			t.Errorf("%v: code=%d err=%v\n%s", c, code, err, o.String())
		}
		if strings.HasPrefix(c[0], "/mem") {
			mem = memfs.NewMemFS()
		}
	}
}

// TestDirListFollowsOutsideRename runs testdata/dirlist.c's outside mode in a
// host bind: while the guest holds a descriptor of o, the host renames o to
// q, makes a new o and adds q/host; the descriptor lists q, host included.
func TestDirListFollowsOutsideRename(t *testing.T) {
	dirListOutside(t, "outside", func(base string) []error {
		return []error{
			os.Rename(filepath.Join(base, "o"), filepath.Join(base, "q")),
			os.Mkdir(filepath.Join(base, "o"), 0o755),
			os.WriteFile(filepath.Join(base, "o", "impostor"), nil, 0o644),
			os.WriteFile(filepath.Join(base, "q", "host"), nil, 0o644),
		}
	})
}

// TestDirRemovedOutside is TestDirListFollowsOutsideRename with o removed
// instead: the descriptor stats with no links and lists nothing, as one of a
// directory the guest removes.
func TestDirRemovedOutside(t *testing.T) {
	dirListOutside(t, "removed", func(base string) []error {
		return []error{os.RemoveAll(filepath.Join(base, "o"))}
	})
}

func dirListOutside(t *testing.T, mode string, change func(base string) []error) {
	root, prog := guestRoot(t, "dirlist")
	host := t.TempDir()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	cfg := Config{
		Args:   []string{"dirlist", "/bind", mode},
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
	base := filepath.Join(host, "dirlist")
	for sc.Scan() {
		o.WriteString(sc.Text() + "\n")
		if sc.Text() == "ready" {
			for _, err := range change(base) {
				if err != nil {
					t.Error(err)
				}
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
